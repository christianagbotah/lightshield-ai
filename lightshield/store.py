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
from lightshield.envelope import verify_for_tenant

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
CREATE TABLE IF NOT EXISTS cases (
 tenant TEXT NOT NULL, id TEXT NOT NULL, alert TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('OPEN','REVIEWED','CLOSED')),
 opened_by TEXT NOT NULL, reviewed_by TEXT, PRIMARY KEY(tenant,id));
"""

class LabStore:
    def __init__(self, path, tenant, keys, *, limit=120):
        if not isinstance(tenant,str) or not re.fullmatch(r"LAB-[A-Z0-9-]{1,40}",tenant):
            raise ValueError("Synthetic tenant required")
        if not keys or not set(keys) <= INSTITUTIONS or any(type(k) is not bytes or len(k)<32 for k in keys.values()) or len(set(keys.values()))!=len(keys):
            raise ValueError("Distinct source keys required")
        if type(limit) is not int or not 1<=limit<=10000:
            raise ValueError("Invalid rate limit")
        self.tenant, self.keys, self.limit = tenant, dict(keys), limit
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
        if version not in (0,1):
            self.db.close()
            raise ValueError("Unsupported schema version")
        self.db.executescript(SCHEMA)
        self.db.execute("PRAGMA user_version=1")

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
        body = {"tenant":self.tenant,"seq":seq,"action":action,"detail":detail}
        self.db.execute("INSERT INTO audit VALUES(?,?,?,?,?)",(self.tenant,seq,canonical(body).decode(),prev,digest({"body":body,"previous":prev})))

    def _reject(self, reason, fingerprint, now):
        self.db.execute("INSERT INTO quarantine VALUES(?,?,?,?)",(self.tenant,now,reason,fingerprint))
        self._audit("REJECTED",{"reason":reason,"fingerprint":fingerprint})
        return "REJECTED:"+reason

    def ingest(self, envelope):
        now = int(time.time())
        try:
            raw = canonical(envelope)
        except (ValueError,TypeError,RecursionError):
            raw = b"invalid"
        fingerprint = hashlib.sha256(raw).hexdigest()
        with self.transaction():
            if len(raw)>16384:
                return self._reject("SIZE",fingerprint,now)
            try:
                event = verify_for_tenant(envelope,self.tenant,self.keys)
            except (ValueError,TypeError,KeyError,AttributeError,OverflowError):
                return self._reject("INVALID_ENVELOPE",fingerprint,now)
            body = canonical(asdict(event)).decode()
            old = self.db.execute("SELECT body FROM events WHERE tenant=? AND id=?",(self.tenant,event.id)).fetchone()
            if old:
                if old[0] == body:
                    return "DUPLICATE"
                return self._reject("CONFLICT",fingerprint,now)
            count = self.db.execute("SELECT COUNT(*) FROM events WHERE tenant=? AND source=? AND received>?",(self.tenant,event.institution,now-60)).fetchone()[0]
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
