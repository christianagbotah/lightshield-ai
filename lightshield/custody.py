"""Encrypted case snapshots and detached lab checkpoint signatures.

The signer demonstrates a separate trust role, not a genuinely external timestamp
authority or production evidence custodian.
"""
import json
import time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature
from lightshield.core import canonical,digest
from lightshield.connector import verify_source
from dataclasses import asdict
from lightshield.cases import require
from lightshield.store import verify_audit

SCHEMA="""
CREATE TABLE IF NOT EXISTS evidence_snapshots(
 tenant TEXT NOT NULL, case_id TEXT NOT NULL, digest TEXT NOT NULL,
 ciphertext BLOB NOT NULL, PRIMARY KEY(tenant,case_id),
 FOREIGN KEY(tenant,case_id) REFERENCES cases(tenant,id));
"""

class Custody:
    def __init__(self,store,vault):
        self.store,self.vault=store,vault
        if store.db.in_transaction:
            raise RuntimeError("Initialize custody before transactions")
        store.db.executescript(SCHEMA)

    def capture(self,actor,case_id):
        require(actor,{"ANALYST"})
        s=self.store
        with s.transaction():
            row=s.db.execute("SELECT alert,opened_by,state FROM cases WHERE tenant=? AND id=?",(s.tenant,case_id)).fetchone()
            if not row or row[1]!=actor.id:
                raise PermissionError("Case owner required")
            previous=s.db.execute("SELECT digest FROM evidence_snapshots WHERE tenant=? AND case_id=?",(s.tenant,case_id)).fetchone()
            if previous:
                self.read(actor,case_id)
                return previous[0]
            if row[2]!="OPEN": raise ValueError("Snapshot must be captured before review")
            report=s.report()
            alert=next((a for a in report["alerts"] if a["id"]==row[0]),None)
            if not alert: raise ValueError("Alert evidence unavailable")
            events=[e for e in report["events"] if e["id"] in set(alert["event_ids"])]
            if {e["id"] for e in events}!=set(alert["event_ids"]): raise ValueError("Incomplete evidence")
            source_envelopes=[]
            for event in events:
                row_envelope=s.db.execute("SELECT envelope FROM events WHERE tenant=? AND id=?",(s.tenant,event["id"])).fetchone()
                if not row_envelope: raise ValueError("Missing original envelope")
                envelope=json.loads(row_envelope[0])
                if asdict(verify_source(envelope,s.tenant,s.keys,s.connector_keys))!=event:
                    raise PermissionError("Original envelope differs from stored event")
                source_envelopes.append(envelope)
            body={"version":1,"mode":"SYNTHETIC_ONLY","tenant":s.tenant,"case_id":case_id,
                  "captured_by":actor.id,"captured_at":int(time.time()),"alert":alert,"events":events,"source_envelopes":source_envelopes}
            hash_value=digest(body)
            ciphertext=self.vault.seal(canonical(body),s.tenant,"case-snapshot",case_id)
            s.db.execute("INSERT INTO evidence_snapshots VALUES(?,?,?,?)",(s.tenant,case_id,hash_value,ciphertext))
            s._audit("SNAPSHOT_CAPTURE",{"case":case_id,"digest":hash_value,"actor":actor.id})
            return hash_value

    def read(self,actor,case_id):
        require(actor,{"ANALYST","SUPERVISOR","AUDITOR"})
        s=self.store
        row=s.db.execute("SELECT digest,ciphertext FROM evidence_snapshots WHERE tenant=? AND case_id=?",(s.tenant,case_id)).fetchone()
        if not row: raise ValueError("No snapshot")
        body=json.loads(self.vault.open(row[1],s.tenant,"case-snapshot",case_id))
        if body["tenant"]!=s.tenant or body["case_id"]!=case_id or digest(body)!=row[0]:
            raise PermissionError("Snapshot integrity failed")
        # Capture must match its audit record; external anchoring is a separate check.
        audit=s.audit()
        if not any(r["body"]["action"]=="SNAPSHOT_CAPTURE" and r["body"]["detail"]["case"]==case_id and r["body"]["detail"]["digest"]==row[0] for r in audit):
            raise PermissionError("Snapshot audit reference missing")
        return {"body":body,"digest":row[0]}

def public_bytes(public_key):
    return public_key.public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)

def sign_checkpoint(private_key,tenant,audit):
    if not isinstance(private_key,Ed25519PrivateKey) or not audit:
        raise ValueError("Signing key and nonempty audit required")
    head=audit[-1]["hash"]
    if not verify_audit(audit,tenant,head):
        raise ValueError("Invalid audit chain")
    body={"version":1,"mode":"SYNTHETIC_ONLY","tenant":tenant,"sequence":len(audit),
          "head":head,"key_id":digest(public_bytes(private_key.public_key()).hex())}
    return {"body":body,"signature":private_key.sign(canonical(body)).hex()}

def verify_checkpoint(public_key,checkpoint,tenant,audit,expected_head):
    """Caller must supply independently trusted public key and expected head."""
    try:
        if not isinstance(public_key,Ed25519PublicKey) or not audit:
            return False
        body=checkpoint["body"]
        expected={"version":1,"mode":"SYNTHETIC_ONLY","tenant":tenant,"sequence":len(audit),
                  "head":expected_head,"key_id":digest(public_bytes(public_key).hex())}
        if body!=expected or not verify_audit(audit,tenant,expected_head): return False
        public_key.verify(bytes.fromhex(checkpoint["signature"]),canonical(body))
        return True
    except (InvalidSignature,ValueError,KeyError,TypeError,AttributeError):
        return False
