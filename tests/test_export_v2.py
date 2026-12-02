import tempfile,unittest
from copy import deepcopy
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lightshield.core import scenario,INSTITUTIONS,digest
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.cases import Actor,Cases
from lightshield.vault import Vault
from lightshield.custody import Custody,sign_checkpoint
from lightshield.export_v2 import package_v2,verify_package_v2

class EvidenceV2Tests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory();self.addCleanup(temp.cleanup)
        self.keys={s:bytes([i])*32 for i,s in enumerate(sorted(INSTITUTIONS),1)}
        self.store=LabStore(Path(temp.name)/"lab.sqlite","LAB-A",self.keys)
        self.addCleanup(self.store.close)
        self.custody=Custody(self.store,Vault(b"v"*32))
        self.auditor=Actor("LAB-USER-C","AUDITOR")
        self.analyst=Actor("LAB-USER-A","ANALYST")
        self.supervisor=Actor("LAB-USER-B","SUPERVISOR")
        self.signer=Ed25519PrivateKey.generate()
        for e in scenario():self.store.ingest(sign_for_tenant(e,"LAB-A",self.keys[e.institution]))
        cases=Cases(self.store)
        for alert in self.store.report()["alerts"]:
            cid=cases.open(self.analyst,alert["id"])
            self.custody.capture(self.analyst,cid);cases.review(self.supervisor,cid);cases.close(self.supervisor,cid)

    def export(self):
        return package_v2(self.store,self.auditor,self.custody,self.signer)

    def verify(self,bundle,head=None,**kwargs):
        return verify_package_v2(bundle,self.signer.public_key(),"LAB-A",head or self.store.audit()[-1]["hash"],**kwargs)

    def test_complete_roundtrip(self):
        b=self.export()
        self.assertTrue(self.verify(b));self.assertTrue(self.verify(b,source_keys=self.keys))
        self.assertEqual(len(b["payload"]["snapshots"]),3)
        self.assertEqual(len(b["payload"]["source_envelopes"]),9)

    def test_untrusted_signer_tenant_head(self):
        b=self.export();head=self.store.audit()[-1]["hash"]
        self.assertFalse(verify_package_v2(b,Ed25519PrivateKey.generate().public_key(),"LAB-A",head))
        self.assertFalse(verify_package_v2(b,self.signer.public_key(),"LAB-B",head))
        self.assertFalse(self.verify(b,"0"*64))
        self.assertFalse(self.verify(b,source_keys={s:b"x"*32 for s in self.keys}))

    def test_tampering_and_omission(self):
        b=self.export()
        for key in ("cases","snapshots","source_envelopes"):
            altered=deepcopy(b);altered["payload"][key].pop()
            self.assertFalse(self.verify(altered))
        altered=deepcopy(b);altered["payload"]["report"]["events"][0]["amount_minor"]+=1
        self.assertFalse(self.verify(altered))
        altered=deepcopy(b);altered["audit"].pop();self.assertFalse(self.verify(altered))

    def test_replay_against_new_head(self):
        first=self.export();old=self.store.audit()[-1]["hash"]
        self.export();self.assertFalse(self.verify(first))
        self.assertTrue(self.verify(first,old))

    def test_missing_snapshot_rolls_back(self):
        self.store.db.execute("DELETE FROM evidence_snapshots")
        old=self.store.audit()
        with self.assertRaises(ValueError):self.export()
        self.assertEqual(self.store.audit(),old)

    def test_altered_case_rejected(self):
        self.store.db.execute("UPDATE cases SET state='OPEN'")
        with self.assertRaises(ValueError):self.export()

    def test_auditor_only(self):
        with self.assertRaises(PermissionError):package_v2(self.store,self.analyst,self.custody,self.signer)

    def test_valid_signature_cannot_hide_missing_evidence(self):
        b=self.export();b["payload"]["snapshots"].pop()
        audit=b["audit"];last=audit[-1]
        last["body"]["detail"]["payload_digest"]=digest(b["payload"])
        last["hash"]=digest({"body":last["body"],"previous":last["previous"]})
        b["checkpoint"]=sign_checkpoint(self.signer,"LAB-A",audit)
        self.assertFalse(self.verify(b,last["hash"]))

    def test_standalone_offline_verifier(self):
        import json,subprocess,sys
        from lightshield.custody import public_bytes
        bundle=self.export()
        with tempfile.TemporaryDirectory() as td:
            path=Path(td)/"package.json"; key=Path(td)/"trusted.pub"
            path.write_text(json.dumps(bundle))
            key.write_text(public_bytes(self.signer.public_key()).hex())
            cmd=[sys.executable,"-m","lightshield.verify_evidence",str(path),"--trusted-key-file",str(key),"--tenant","LAB-A","--expected-head",self.store.audit()[-1]["hash"]]
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertTrue(json.loads(result.stdout)["verified"])
            path.write_text('{"payload":{},"payload":{}}')
            result=subprocess.run(cmd,capture_output=True,text=True,timeout=15)
            self.assertEqual(result.returncode,1)
            self.assertFalse(json.loads(result.stdout)["verified"])
