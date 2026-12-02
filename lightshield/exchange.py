"""Local synthetic-only minimized intelligence release; no network transmission.

Fixed UTC day and one configured recipient per store. Threshold suppression is
not differential privacy, and published counts can still disclose information.
"""
import json,re
from datetime import date,datetime,timezone,timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.exceptions import InvalidSignature
from lightshield.core import canonical,digest,INSTITUTIONS
from lightshield.cases import require
from lightshield.store import verify_audit

DOMAIN=b"LightShield/synthetic/exchange/v1\x00"
RECIPIENT=re.compile(r"LAB-RECIPIENT-[A-Z0-9-]{1,32}")
RULES=("AUTH_ANOMALY","CROSS_INSTITUTION","LEDGER_INTEGRITY")
MIN_GROUP=3
SCHEMA="""
CREATE TABLE IF NOT EXISTS exchange_release(
 tenant TEXT NOT NULL, source TEXT NOT NULL, day TEXT NOT NULL,
 recipient TEXT NOT NULL, proposed_by TEXT NOT NULL, approved_by TEXT,
 body TEXT NOT NULL, signature TEXT,
 PRIMARY KEY(tenant,source,day));
"""

def _day(value):
    if not isinstance(value,str) or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}",value):
        raise ValueError("UTC day required")
    return date.fromisoformat(value)

def _valid_body(body):
    if not isinstance(body,dict) or set(body)!={"version","mode","purpose","tenant","source","recipient","day","counts"}:return False
    if type(body["version"]) is not int or body["version"]!=1 or body["mode"]!="SYNTHETIC_ONLY" or body["purpose"]!="DEFENSIVE_REVIEW":return False
    if not isinstance(body["tenant"],str) or not re.fullmatch(r"LAB-[A-Z0-9-]{1,40}",body["tenant"]):return False
    if body["source"] not in INSTITUTIONS or not isinstance(body["recipient"],str) or not RECIPIENT.fullmatch(body["recipient"]):return False
    _day(body["day"])
    counts=body["counts"]
    return isinstance(counts,dict) and set(counts)==set(RULES) and all(v is None or type(v) is int and MIN_GROUP<=v<=1000 for v in counts.values())

def verify_release(bundle,key,tenant,recipient,source,day):
    """Recipient trust configuration is independent of the package."""
    try:
        if not isinstance(key,Ed25519PublicKey) or set(bundle)!={"body","signature"}:return False
        body=bundle["body"]
        if not _valid_body(body) or (body["tenant"],body["recipient"],body["source"],body["day"])!=(tenant,recipient,source,day):return False
        if not isinstance(bundle["signature"],str) or not re.fullmatch(r"[0-9a-f]{128}",bundle["signature"]):return False
        key.verify(bytes.fromhex(bundle["signature"]),DOMAIN+canonical(body))
        return True
    except (InvalidSignature,ValueError,TypeError,KeyError,AttributeError,OverflowError):return False

class Exchange:
    def __init__(self,store,custody,recipient,signer,*,clock=None):
        if custody.store is not store or not isinstance(recipient,str) or not RECIPIENT.fullmatch(recipient) or not isinstance(signer,Ed25519PrivateKey):
            raise ValueError("Trusted exchange configuration required")
        if store.db.in_transaction:raise RuntimeError("Initialize before transactions")
        self.store,self.custody,self.recipient,self.signer=store,custody,recipient,signer
        self.clock=clock or (lambda:datetime.now(timezone.utc))
        store.db.executescript(SCHEMA)

    def propose(self,actor,source,day):
        require(actor,{"ANALYST"})
        target=_day(day);today=self.clock().date()
        if source not in INSTITUTIONS or not today-timedelta(days=30)<=target<today:
            raise ValueError("Only a completed UTC day within 30 days may be proposed")
        s=self.store
        with s.transaction():
            previous=s.db.execute("SELECT recipient,proposed_by,body FROM exchange_release WHERE tenant=? AND source=? AND day=?",(s.tenant,source,day)).fetchone()
            if previous:
                if previous[0]!=self.recipient or previous[1]!=actor.id:raise PermissionError("Existing release scope or owner differs")
                return digest(json.loads(previous[2]))
            groups={rule:set() for rule in RULES}
            rows=s.db.execute("SELECT id FROM cases WHERE tenant=? AND state IN ('REVIEWED','CLOSED') ORDER BY id",(s.tenant,)).fetchall()
            if len(rows)>500:raise ValueError("Review capacity exceeded")
            for (cid,) in rows:
                snap=self.custody.read(actor,cid)["body"]
                alert=snap["alert"];rule=alert["rule"]
                if rule not in groups:continue
                # Include only events of the named source, on the exact UTC day.
                for event in snap["events"]:
                    if event["institution"]==source and datetime.fromisoformat(event["timestamp"]).date()==target:
                        groups[rule].add(event["subject"])
            counts={rule:len(group) if len(group)>=MIN_GROUP else None for rule,group in groups.items()}
            body={"version":1,"mode":"SYNTHETIC_ONLY","purpose":"DEFENSIVE_REVIEW","tenant":s.tenant,"source":source,"recipient":self.recipient,"day":day,"counts":counts}
            if not _valid_body(body):raise ValueError("Invalid aggregate")
            s.db.execute("INSERT INTO exchange_release VALUES(?,?,?,?,?,NULL,?,NULL)",(s.tenant,source,day,self.recipient,actor.id,canonical(body).decode()))
            s._audit("EXCHANGE_PROPOSE",{"actor":actor.id,"source":source,"day":day,"recipient":self.recipient,"digest":digest(body)})
            return digest(body)

    def review_proposal(self,actor,source,day):
        require(actor,{"SUPERVISOR"})
        _day(day);s=self.store
        with s.transaction():
            row=s.db.execute("SELECT recipient,proposed_by,body FROM exchange_release WHERE tenant=? AND source=? AND day=?",(s.tenant,source,day)).fetchone()
            if not row or row[0]!=self.recipient or row[1]==actor.id:raise PermissionError("Independent review required")
            body=json.loads(row[2])
            if not _valid_body(body) or (body["tenant"],body["source"],body["recipient"],body["day"])!=(s.tenant,source,self.recipient,day):
                raise ValueError("Invalid proposal")
            self._check_commitment(body,row[1])
            return {"body":body,"digest":digest(body)}

    def _check_commitment(self,body,proposer):
        s=self.store;records=s.audit()
        if not records or not verify_audit(records,s.tenant,records[-1]["hash"]):
            raise PermissionError("Audit chain failed")
        detail={"actor":proposer,"source":body["source"],"day":body["day"],"recipient":body["recipient"],"digest":digest(body)}
        if not any(r["body"]["action"]=="EXCHANGE_PROPOSE" and r["body"]["detail"]==detail for r in records):
            raise PermissionError("Proposal audit commitment missing")

    def approve(self,actor,source,day,expected_digest):
        require(actor,{"SUPERVISOR"})
        _day(day);s=self.store
        with s.transaction():
            row=s.db.execute("SELECT recipient,proposed_by,approved_by,body,signature FROM exchange_release WHERE tenant=? AND source=? AND day=?",(s.tenant,source,day)).fetchone()
            if not row or row[0]!=self.recipient or row[1]==actor.id:raise PermissionError("Independent approval and matching recipient required")
            body=json.loads(row[3])
            if not _valid_body(body) or digest(body)!=expected_digest or (body["tenant"],body["source"],body["recipient"],body["day"])!=(s.tenant,source,self.recipient,day):
                raise ValueError("Exact proposal digest required")
            # Confirm proposal still has its original audit commitment.
            self._check_commitment(body,row[1])
            if row[2]:
                if row[2]!=actor.id:raise PermissionError("Already approved")
                result={"body":body,"signature":row[4]}
                if not verify_release(result,self.signer.public_key(),s.tenant,self.recipient,source,day):raise PermissionError("Release integrity failed")
                detail={"actor":actor.id,"source":source,"day":day,"recipient":self.recipient,"digest":expected_digest}
                if not any(r["body"]["action"]=="EXCHANGE_APPROVE" and r["body"]["detail"]==detail for r in s.audit()):
                    raise PermissionError("Approval audit commitment missing")
                return result
            tag=self.signer.sign(DOMAIN+canonical(body)).hex()
            s.db.execute("UPDATE exchange_release SET approved_by=?,signature=? WHERE tenant=? AND source=? AND day=?",(actor.id,tag,s.tenant,source,day))
            s._audit("EXCHANGE_APPROVE",{"actor":actor.id,"source":source,"day":day,"recipient":self.recipient,"digest":expected_digest})
            return {"body":body,"signature":tag}
