import unittest
import tempfile
from pathlib import Path
from dataclasses import replace
from copy import deepcopy
from lightshield.core import scenario
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore, verify_audit

class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.path=Path(self.tmp.name)/"lab.sqlite"
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"c"*32}
        self.store=LabStore(self.path,"LAB-A",self.keys,limit=10)
        self.addCleanup(self.tmp.cleanup)
        self.addCleanup(lambda:self.store.close())
    def signed(self,e):
        return sign_for_tenant(e,"LAB-A",self.keys[e.institution])
    def test_persistence(self):
        e=scenario()[0]
        self.assertEqual(self.store.ingest(self.signed(e)),"ACCEPTED")
        self.store.close()
        self.store=LabStore(self.path,"LAB-A",self.keys)
        self.assertEqual(self.store.ingest(self.signed(e)),"DUPLICATE")
        self.assertEqual(self.store.events(),[e])
    def test_tenant_scope(self):
        self.store.ingest(self.signed(scenario()[0]))
        other=LabStore(self.path,"LAB-B",self.keys)
        try:
            self.assertEqual(other.events(),[])
            self.assertEqual(other.audit(),[])
            self.assertEqual(other.ingest(self.signed(scenario()[0])),"REJECTED:INVALID_ENVELOPE")
            self.assertEqual(other.ingest(sign_for_tenant(scenario()[0],"LAB-B",self.keys[scenario()[0].institution])),"ACCEPTED")
        finally: other.close()
        self.assertEqual(len(self.store.events()),1)
    def test_invalid_quarantine(self):
        env=self.signed(scenario()[0])
        env["inner"]["event"]["amount_minor"]=999
        self.assertEqual(self.store.ingest(env),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(self.store.events(),[])
        self.assertEqual(self.store.quarantine()[0][0],"INVALID_ENVELOPE")
    def test_conflict(self):
        e=scenario()[0]
        self.store.ingest(self.signed(e))
        self.assertEqual(self.store.ingest(self.signed(replace(e,subject="SYN-CONFLICT"))),"REJECTED:CONFLICT")
    def test_rate(self):
        self.store.limit=1
        events=scenario()
        self.assertEqual(self.store.ingest(self.signed(events[0])),"ACCEPTED")
        self.assertEqual(self.store.ingest(self.signed(events[1])),"REJECTED:RATE_LIMIT")
    def test_audit(self):
        for e in scenario(): self.store.ingest(self.signed(e))
        records=self.store.audit()
        head=records[-1]["hash"]
        self.assertTrue(verify_audit(records,"LAB-A",head))
        altered=deepcopy(records)
        altered[0]["body"]["action"]="changed"
        self.assertFalse(verify_audit(altered,"LAB-A",head))
        self.assertFalse(verify_audit(records[:-1],"LAB-A",head))
        self.assertEqual(len(self.store.report()["alerts"]),3)
    def test_permissions(self):
        self.assertEqual(self.path.stat().st_mode & 0o777,0o600)
