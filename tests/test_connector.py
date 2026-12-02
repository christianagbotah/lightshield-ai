import json,tempfile,time,unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lightshield.connector import ConnectorKey,ConnectorRegistry,sign_connector,verify_connector
from lightshield.core import scenario
from lightshield.custody import Custody,public_bytes
from lightshield.cases import Actor,Cases
from lightshield.envelope import sign_for_tenant
from lightshield.export_v2 import package_v2,verify_package_v2
from lightshield.store import LabStore
from lightshield.vault import Vault

class ConnectorTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.path=Path(td.name)/"lab.sqlite"
        self.now=int(time.time())
        self.signer=Ed25519PrivateKey.generate()
        self.tenant="LAB-A";self.source="DEMO-BANK-A";self.kid="LAB-KEY-A"
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"c"*32}
        self.record=ConnectorKey(self.tenant,self.source,self.kid,public_bytes(self.signer.public_key()),self.now-1000,self.now+1000)
        self.registry=ConnectorRegistry([self.record])
    def signed(self,event=None,**kwargs):
        return sign_connector(event or scenario()[0],kwargs.get("tenant",self.tenant),kwargs.get("kid",self.kid),kwargs.get("signer",self.signer),kwargs.get("issued",self.now))
    def open(self,registry=None):
        s=LabStore(self.path,self.tenant,self.keys,connector_keys=registry if registry is not None else self.registry)
        self.addCleanup(s.close);return s
    def test_wire_acceptance_and_original_preservation(self):
        s=self.open();envelope=self.signed()
        self.assertEqual(s.ingest_json(json.dumps(envelope).encode()),"ACCEPTED")
        self.assertEqual(s.ingest(envelope),"DUPLICATE")
        self.assertEqual(json.loads(s.db.execute("SELECT envelope FROM events").fetchone()[0]),envelope)
    def test_tampering_source_and_tenant(self):
        s=self.open()
        for field,value in [("tenant","LAB-B"),("signature","0"*128)]:
            bad=self.signed();bad[field]=value
            self.assertEqual(s.ingest(bad),"REJECTED:INVALID_ENVELOPE")
        bad=self.signed();bad["inner"]["event"]["amount_minor"]=1
        self.assertEqual(s.ingest(bad),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(s.ingest(self.signed(scenario()[7])),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(s.ingest(self.signed(kid="LAB-KEY-UNKNOWN")),"REJECTED:INVALID_ENVELOPE")
    def test_freshness_and_no_downgrade(self):
        s=self.open()
        for issued in (self.now-301,self.now+60):
            self.assertEqual(s.ingest(self.signed(issued=issued)),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(s.ingest(sign_for_tenant(scenario()[0],self.tenant,self.keys[self.source])),"REJECTED:INVALID_ENVELOPE")
    def test_revoked_key_historical_signature_only(self):
        from dataclasses import replace
        retired=ConnectorRegistry([replace(self.record,enabled=False)])
        envelope=self.signed()
        self.assertEqual(verify_connector(envelope,self.tenant,retired),scenario()[0])
        s=self.open(retired)
        self.assertEqual(s.ingest(envelope),"REJECTED:INVALID_ENVELOPE")
    def test_expiry_and_key_reuse(self):
        from dataclasses import replace
        with self.assertRaises(ValueError):ConnectorRegistry([self.record,replace(self.record,tenant="LAB-B")])
        with self.assertRaises(ValueError):verify_connector(self.signed(),self.tenant,self.registry,now=self.now+1000)
    def test_mixed_custody_and_export(self):
        s=self.open()
        for event in scenario():
            envelope=self.signed(event) if event.institution==self.source else sign_for_tenant(event,self.tenant,self.keys[event.institution])
            self.assertEqual(s.ingest(envelope),"ACCEPTED")
        custody=Custody(s,Vault(b"v"*32));cases=Cases(s)
        analyst=Actor("LAB-USER-A","ANALYST");auditor=Actor("LAB-USER-B","AUDITOR")
        for alert in s.report()["alerts"]:
            case=cases.open(analyst,alert["id"]);custody.capture(analyst,case)
        anchor=Ed25519PrivateKey.generate();bundle=package_v2(s,auditor,custody,anchor)
        args=(bundle,anchor.public_key(),self.tenant,s.audit()[-1]["hash"])
        self.assertTrue(verify_package_v2(*args,source_keys=self.keys,connector_keys=self.registry))
        self.assertFalse(verify_package_v2(*args,source_keys=self.keys))
        self.assertTrue(verify_package_v2(*args)) # audit attestation only
        self.assertTrue(any(e["version"]==3 for e in bundle["payload"]["source_envelopes"]))
        self.assertTrue(any(e["version"]==3 for snap in bundle["payload"]["snapshots"] for e in snap["body"]["source_envelopes"]))
    def test_retired_key_remains_available_to_custody(self):
        from dataclasses import replace
        s=self.open();e=self.signed();self.assertEqual(s.ingest(e),"ACCEPTED")
        old=ConnectorRegistry([replace(self.record,enabled=False)])
        self.assertEqual(verify_connector(e,self.tenant,old),scenario()[0])
        other=self.open(old)
        self.assertEqual(other.ingest(e),"REJECTED:INVALID_ENVELOPE")

    def test_rotation_keeps_original_evidence(self):
        from dataclasses import replace
        new=Ed25519PrivateKey.generate()
        record=ConnectorKey(self.tenant,self.source,"LAB-KEY-NEW",public_bytes(new.public_key()),self.now-60,self.now+600)
        registry=ConnectorRegistry([replace(self.record,enabled=False),record])
        s=self.open();original=self.signed();self.assertEqual(s.ingest(original),"ACCEPTED")
        rotated=self.open(registry)
        self.assertEqual(rotated.ingest(self.signed(kid="LAB-KEY-NEW",signer=new)),"DUPLICATE")
        self.assertEqual(rotated.ingest(self.signed(scenario()[1],kid="LAB-KEY-NEW",signer=new)),"ACCEPTED")
        self.assertEqual(rotated.ingest(original),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(json.loads(rotated.db.execute("SELECT envelope FROM events WHERE id=?",(scenario()[0].id,)).fetchone()[0]),original)
