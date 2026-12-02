"""Durable synthetic lab event store. No network interface or real customer data."""
import json
import sqlite3
import os
import time
import hashlib
import re
from contextlib import contextmanager
from dataclasses import asdict
from pathlib import Path
from lightshield.core import Event, canonical, digest, analyze, INSTITUTIONS
from lightshield.connector import ConnectorRegistry, bounded_shape as connector_shape, verify_source

MAX_ENVELOPE_BYTES=16384

class CapacityError(RuntimeError):
    """Audit capacity exhausted: callers must not proceed without evidence."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
 tenant TEXT NOT NULL, id TEXT NOT NULL, source TEXT NOT NULL,
 received INTEGER NOT NULL, body TEXT NOT NULL, envelope TEXT NOT NULL,
 PRIMARY KEY(tenant,id));
CREATE INDEX IF NOT EXISTS event_rate ON events(tenant,source,received);
CREATE TABLE IF NOT EXISTS quarantine (
 tenant TEXT NOT NULL, received INTEGER NOT NULL, reason TEXT NOT NULL,
 fingerprint TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (
 tenant TEXT NOT NULL, seq INTEGER NOT NULL, body TEXT NOT NULL,
 previous TEXT NOT NULL, hash TEXT NOT NULL, PRIMARY KEY(tenant,seq));
CREATE TABLE IF NOT EXISTS ingest_budget (
 tenant TEXT PRIMARY KEY, window INTEGER NOT NULL, attempts INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS quarantine_tenant ON quarantine(tenant,received);
CREATE TABLE IF NOT EXISTS cases (
 tenant TEXT NOT NULL, id TEXT NOT NULL, alert TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('OPEN','REVIEWED','CLOSED')),
 opened_by TEXT NOT NULL, reviewed_by TEXT, PRIMARY KEY(tenant,id));
"""

class LabStore:
    def __init__(self, path, tenant, keys, *, limit=120, max_events=1000,
                 max_audit=10000, max_quarantine=1000, attempt_limit=600,
                 audit_reserve=1000, connector_keys=None):
        if not isinstance(tenant,str) or not re.fullmatch(r"LAB-[A-Z0-9-]{1,40}",tenant):
            raise ValueError("Synthetic tenant required")
        if not keys or not set(keys) <= INSTITUTIONS or any(type(k) is not bytes or len(k)<32 for k in keys.values()) or len(set(keys.values()))!=len(keys):
            raise ValueError("Distinct source keys required")
        if type(limit) is not int or not 1<=limit<=10000:
            raise ValueError("Invalid rate limit")
        for value, ceiling in ((max_events,1000),(max_audit,10000),(max_quarantine,1000),(attempt_limit,10000)):
            if type(value) is not int or not 1<=value<=ceiling:
                raise ValueError("Invalid lab capacity")
        if type(audit_reserve) is not int or not 0<audit_reserve<max_audit:
            raise ValueError("Invalid audit reserve")
        if connector_keys is not None and not isinstance(connector_keys,ConnectorRegistry):raise ValueError('Trusted connector registry required')
        self.connector_keys=connector_keys if connector_keys is not None else ConnectorRegistry()
        self.tenant, self.keys, self.limit = tenant, dict(keys), limit
        self.max_events,self.max_audit,self.max_quarantine=max_events,max_audit,max_quarantine
        self.attempt_limit,self.audit_reserve=attempt_limit,audit_reserve
        path = Path(path)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        if path.stat().st_mode & 0o077:
            raise PermissionError("Database must be private")
        self.db = sqlite3.connect(path, timeout=10, isolation_level=None)
        self.db.execute("PRAGMA foreign_keys=ON")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        version = self.db.execute("PRAGMA user_version").fetchone()[0]
        if version not in (0,1,2):
            self.db.close()
            raise ValueError("Unsupported schema version")
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA user_version=2")

    def close(self):
        self.db.close()

    @contextmanager
    def transaction(self):
        if self.db.in_transaction:
            # Nested application operation under the outer authenticated transaction.
            self.db.execute("SAVEPOINT lab_nested")
            try:
                yield
                self.db.execute("RELEASE lab_nested")
            except BaseException:
                self.db.execute("ROLLBACK TO lab_nested")
                self.db.execute("RELEASE lab_nested")
                raise
            return
        self.db.execute("BEGIN IMMEDIATE")
        try:
            yield
            self.db.execute("COMMIT")
        except BaseException:
            self.db.execute("ROLLBACK")
            raise

    def _audit(self, action, detail):
        last = self.db.execute("SELECT seq,hash FROM audit WHERE tenant=? ORDER BY seq DESC LIMIT 1",(self.tenant,)).fetchone()
        seq, prev = (last[0]+1,last[1]) if last else (1,"0"*64)
        if seq>self.max_audit:
            raise CapacityError("Audit capacity exhausted; preserve and externally anchor the ledger")
        body = {"tenant":self.tenant,"seq":seq,"action":action,"detail":detail}
        self.db.execute("INSERT INTO audit VALUES(?,?,?,?,?)",(self.tenant,seq,canonical(body).decode(),prev,digest({"body":body,"previous":prev})))

    def _count(self,table):
        # Internal fixed table names only.
        if table not in ("events","quarantine","audit"):
            raise ValueError("Unknown capacity table")
        return self.db.execute("SELECT COUNT(*) FROM "+table+" WHERE tenant=?",(self.tenant,)).fetchone()[0]

    def _reject(self, reason, fingerprint, now):
        if self._count("quarantine")>=self.max_quarantine:
            return "REJECTED:QUARANTINE_CAPACITY"
        self.db.execute("INSERT INTO quarantine VALUES(?,?,?,?)",(self.tenant,now,reason,fingerprint))
        self._audit("REJECTED",{"reason":reason,"fingerprint":fingerprint})
        return "REJECTED:"+reason

    def _admit_attempt(self,now):
        window=now//60
        row=self.db.execute("SELECT window,attempts FROM ingest_budget WHERE tenant=?",(self.tenant,)).fetchone()
        # Clock rollback cannot replenish an existing budget.
        if row and window<=row[0]:
            if row[1]>=self.attempt_limit:return False
            self.db.execute("UPDATE ingest_budget SET attempts=attempts+1 WHERE tenant=?",(self.tenant,))
        else:
            self.db.execute("INSERT INTO ingest_budget VALUES(?,?,1) ON CONFLICT(tenant) DO UPDATE SET window=excluded.window,attempts=1",(self.tenant,window))
        return True

    @staticmethod
    def _bounded_shape(envelope):
        # Only the narrow envelope schema is serialized, avoiding arbitrary nested
        # object graphs and huge strings at the local ingestion boundary.
        if type(envelope) is dict and envelope.get("version")==3:return connector_shape(envelope)
        if type(envelope) is not dict or len(envelope)!=4 or set(envelope)!={"version","tenant","inner","signature"}:return False
        inner=envelope["inner"]
        if type(inner) is not dict or len(inner)!=4 or set(inner)!={"version","source","event","signature"}:return False
        event=inner["event"]
        if type(event) is not dict or len(event)!=6 or set(event)!={"id","institution","timestamp","kind","subject","amount_minor"}:return False
        values=(envelope["tenant"],envelope["signature"],inner["source"],inner["signature"],event["id"],event["institution"],event["timestamp"],event["kind"],event["subject"])
        return (all(type(v) is str and len(v)<=256 for v in values)
                and type(envelope["version"]) is int and envelope["version"]==2
                and type(inner["version"]) is int and inner["version"]==1
                and type(event["amount_minor"]) is int and 0<=event["amount_minor"]<=2**63-1)

    def ingest_json(self,data):
        """Bound untrusted wire bytes before JSON parsing; duplicate keys denied."""
        def pairs(items):
            out={}
            for k,v in items:
                if k in out:raise ValueError("Duplicate JSON field")
                out[k]=v
            return out
        reason=None;envelope=None
        if type(data) is not bytes:
            reason="INVALID_ENVELOPE"
        elif len(data)>MAX_ENVELOPE_BYTES:
            reason="SIZE"
        else:
            try:
                envelope=json.loads(data,object_pairs_hook=pairs)
            except (ValueError,UnicodeError,RecursionError):
                reason="INVALID_ENVELOPE"
        return self._ingest(envelope,reason)

    def ingest(self, envelope):
        return self._ingest(envelope)

    def _ingest(self,envelope,reason=None):
        now=int(time.time())
        with self.transaction():
            if not self._admit_attempt(now):
                return "REJECTED:ATTEMPT_LIMIT"
            if self._count("audit")>=self.max_audit-self.audit_reserve:
                return "REJECTED:AUDIT_CAPACITY"
            if reason or not self._bounded_shape(envelope):
                # Invalid/oversized inputs are represented by a fixed marker.
                # This is not a hash of their complete untrusted contents.
                return self._reject(reason or "INVALID_ENVELOPE",digest(["INVALID_INPUT",reason or "SHAPE"]),now)
            raw=canonical(envelope)
            fingerprint=hashlib.sha256(raw).hexdigest()
            if len(raw)>MAX_ENVELOPE_BYTES:
                return self._reject("SIZE",fingerprint,now)
            try:
                event=verify_source(envelope,self.tenant,self.keys,self.connector_keys,now=now)
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
                return self._reject("INVALID_ENVELOPE",fingerprint,now)
            body=canonical(asdict(event)).decode()
            old=self.db.execute("SELECT body FROM events WHERE tenant=? AND id=?",(self.tenant,event.id)).fetchone()
            if old:
                if old[0]==body:return "DUPLICATE"
                return self._reject("CONFLICT",fingerprint,now)
            if self._count("events")>=self.max_events:
                return self._reject("EVENT_CAPACITY",fingerprint,now)
            count=self.db.execute("SELECT COUNT(*) FROM events WHERE tenant=? AND source=? AND received>?",(self.tenant,event.institution,now-60)).fetchone()[0]
            if count>=self.limit:
                return self._reject("RATE_LIMIT",fingerprint,now)
            self.db.execute("INSERT INTO events VALUES(?,?,?,?,?,?)",(self.tenant,event.id,event.institution,now,body,raw.decode()))
            self._audit("ACCEPTED",{"event":event.id,"source":event.institution,"fingerprint":fingerprint})
            return "ACCEPTED"

    def events(self):
        rows = self.db.execute("SELECT body FROM events WHERE tenant=? ORDER BY id",(self.tenant,))
        return [Event(**json.loads(r[0])) for r in rows]

    def report(self):
        return analyze(self.events())

    def audit(self):
        return [{"body":json.loads(b),"previous":p,"hash":h} for b,p,h in self.db.execute("SELECT body,previous,hash FROM audit WHERE tenant=? ORDER BY seq",(self.tenant,))]

    def quarantine(self):
        return self.db.execute("SELECT reason,fingerprint FROM quarantine WHERE tenant=? ORDER BY rowid",(self.tenant,)).fetchall()

def verify_audit(records, tenant, trusted_head):
    prev = "0"*64
    for seq, record in enumerate(records,1):
        body=record["body"]
        if body["tenant"]!=tenant or body["seq"]!=seq or record["previous"]!=prev or record["hash"]!=digest({"body":body,"previous":prev}):
            return False
        prev=record["hash"]
    return prev==trusted_head
