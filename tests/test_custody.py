import unittest
import tempfile
from pathlib import Path
from copy import deepcopy
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lightshield.core import scenario,INSTITUTIONS
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.cases import Actor,Cases
from lightshield.vault import Vault
from lightshield.custody import Custody,sign_checkpoint,verify_checkpoint
from lightshield.identity import Identity,otp
from lightshield.portal import Portal

class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.keys={s:bytes([i])*32 for i,s in enumerate(sorted(INSTITUTIONS),1)}
        self.path=Path(self.tmp.name)/"custody.sqlite"
        self.store=LabStore(self.path,"LAB-A",self.keys)
        self.addCleanup(self.store.close)
        self.vault=Vault(b"v"*32)
        self.custody=Custody(self.store,self.vault)
        self.actor=Actor("LAB-USER-A","ANALYST")
        self.supervisor=Actor("LAB-USER-S","SUPERVISOR")
        for e in scenario():
            self.store.ingest(sign_for_tenant(e,self.store.tenant,self.keys[e.institution]))
        self.case=Cases(self.store).open(self.actor,self.store.report()["alerts"][0]["id"])

    def test_snapshot_is_durable_and_idempotent(self):
        h=self.custody.capture(self.actor,self.case)
        snapshot=self.custody.read(self.actor,self.case)
        self.assertEqual(snapshot["digest"],h)
        self.assertEqual(self.custody.capture(self.actor,self.case),h)
        other=LabStore(self.path,"LAB-A",self.keys)
        try:
            self.assertEqual(Custody(other,Vault(b"v"*32)).read(self.supervisor,self.case),snapshot)
        finally: other.close()

    def test_encrypted_snapshot_tamper(self):
        self.custody.capture(self.actor,self.case)
        ct=self.store.db.execute("SELECT ciphertext FROM evidence_snapshots").fetchone()[0]
        self.assertNotIn(b"SYN-",ct)
        self.store.db.execute("UPDATE evidence_snapshots SET ciphertext=?",(ct[:-1]+bytes([ct[-1]^1]),))
        with self.assertRaises(PermissionError): self.custody.read(self.actor,self.case)

    def test_wrong_key(self):
        self.custody.capture(self.actor,self.case)
        with self.assertRaises(PermissionError):
            Custody(self.store,Vault(b"w"*32)).read(self.actor,self.case)

    def test_missing_audit_link(self):
        self.custody.capture(self.actor,self.case)
        self.store.db.execute("DELETE FROM audit WHERE seq=(SELECT MAX(seq) FROM audit)")
        with self.assertRaises(PermissionError): self.custody.read(self.actor,self.case)

    def test_capture_requires_owner(self):
        with self.assertRaises(PermissionError): self.custody.capture(Actor("LAB-USER-B","ANALYST"),self.case)
        with self.assertRaises(PermissionError): self.custody.capture(self.supervisor,self.case)

    def test_tenant_isolation(self):
        self.custody.capture(self.actor,self.case)
        other=LabStore(self.path,"LAB-B",self.keys)
        try:
            with self.assertRaises(ValueError): Custody(other,self.vault).read(self.actor,self.case)
        finally: other.close()

    def test_signatures(self):
        self.custody.capture(self.actor,self.case)
        signer=Ed25519PrivateKey.generate()
        records=self.store.audit()
        head=records[-1]["hash"]
        signed=sign_checkpoint(signer,self.store.tenant,records)
        self.assertTrue(verify_checkpoint(signer.public_key(),signed,self.store.tenant,records,head))
        self.assertFalse(verify_checkpoint(Ed25519PrivateKey.generate().public_key(),signed,self.store.tenant,records,head))
        self.assertFalse(verify_checkpoint(signer.public_key(),signed,"LAB-B",records,head))
        self.assertFalse(verify_checkpoint(signer.public_key(),signed,self.store.tenant,records[:-1],head))
        altered=deepcopy(records)
        altered[0]["body"]["action"]="INVALID"
        self.assertFalse(verify_checkpoint(signer.public_key(),signed,self.store.tenant,altered,head))
        altered_signed=deepcopy(signed)
        altered_signed["signature"]="00"*64
        self.assertFalse(verify_checkpoint(signer.public_key(),altered_signed,self.store.tenant,records,head))

    def test_vault_context_binding(self):
        ct=self.vault.seal(b"synthetic data","LAB-A","otp","LAB-USER-A")
        self.assertEqual(self.vault.open(ct,"LAB-A","otp","LAB-USER-A"),b"synthetic data")
        for tenant,purpose,record in [("LAB-B","otp","LAB-USER-A"),("LAB-A","case-snapshot","LAB-USER-A"),("LAB-A","otp","LAB-USER-B")]:
            with self.assertRaises(PermissionError): self.vault.open(ct,tenant,purpose,record)

    def test_identity_secret_encrypted(self):
        clock=lambda:1800000000
        identity=Identity(self.store,clock,vault=self.vault)
        pw="synthetic password only"
        key=identity.provision("LAB-USER-A","ANALYST",pw)
        blob=self.store.db.execute("SELECT otp_key FROM lab_users WHERE tenant=? AND id=?",(self.store.tenant,"LAB-USER-A")).fetchone()[0]
        self.assertNotEqual(key,blob)
        self.assertEqual(self.vault.open(blob,self.store.tenant,"otp","LAB-USER-A"),key)
        token=identity.login("LAB-USER-A",pw,otp(key,clock()//30))
        self.assertEqual(identity.actor(token,{"ANALYST"}).id,"LAB-USER-A")
        identity_wrong=Identity(self.store,clock,vault=Vault(b"w"*32))
        with self.assertRaises(PermissionError): identity_wrong.login("LAB-USER-A",pw,otp(key,clock()//30))

    def test_source_envelope_capture(self):
        self.custody.capture(self.actor,self.case)
        body=self.custody.read(self.actor,self.case)["body"]
        self.assertEqual(len(body["source_envelopes"]),len(body["events"]))
        self.assertEqual({e["inner"]["event"]["id"] for e in body["source_envelopes"]},{e["id"] for e in body["events"]})

    def test_invalid_original_envelope_rejected(self):
        alert_id=Cases(self.store).list(self.actor)[0]["alert"]
        alert=next(a for a in self.store.report()["alerts"] if a["id"]==alert_id)
        self.store.db.execute("UPDATE events SET envelope='{}' WHERE tenant=? AND id=?",(self.store.tenant,alert["event_ids"][0]))
        with self.assertRaises(ValueError): self.custody.capture(self.actor,self.case)
        self.assertEqual(self.store.db.execute("SELECT COUNT(*) FROM evidence_snapshots").fetchone()[0],0)
