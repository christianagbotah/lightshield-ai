import unittest,tempfile
from pathlib import Path
from copy import deepcopy
from lightshield.core import scenario
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore
from lightshield.cases import Actor,Cases
from lightshield.export import package,verify_package

class CaseTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"c"*32}
        self.path=Path(self.tmp.name)/"test.sqlite"
        self.store=LabStore(self.path,"LAB-A",self.keys)
        self.addCleanup(self.store.close)
        for e in scenario(): self.store.ingest(sign_for_tenant(e,"LAB-A",self.keys[e.institution]))
        self.cases=Cases(self.store)
        self.analyst=Actor("LAB-USER-A","ANALYST")
        self.supervisor=Actor("LAB-USER-B","SUPERVISOR")
        self.auditor=Actor("LAB-USER-C","AUDITOR")
        self.alert=self.store.report()["alerts"][0]["id"]
    def test_lifecycle(self):
        i=self.cases.open(self.analyst,self.alert)
        self.assertEqual(i,self.cases.open(self.analyst,self.alert))
        with self.assertRaises(PermissionError): self.cases.close(self.supervisor,i)
        with self.assertRaises(PermissionError): self.cases.review(Actor(self.analyst.id,"SUPERVISOR"),i)
        self.cases.review(self.supervisor,i)
        self.cases.close(self.supervisor,i)
        self.assertEqual(self.cases.list(self.auditor)[0]["state"],"CLOSED")
    def test_permission(self):
        with self.assertRaises(PermissionError): self.cases.open(self.auditor,self.alert)
        with self.assertRaises(PermissionError): self.cases.list(Actor("LAB-USER-A","OTHER"))
    def test_isolation(self):
        i=self.cases.open(self.analyst,self.alert)
        other=LabStore(self.path,"LAB-B",self.keys)
        try:
            c=Cases(other)
            self.assertEqual(c.list(self.auditor),[])
            with self.assertRaises(ValueError): c.review(self.supervisor,i)
        finally: other.close()
    def test_export(self):
        self.cases.open(self.analyst,self.alert)
        k=b"e"*32
        b=package(self.store,self.auditor,k)
        head=b["body"]["audit_head"]
        self.assertTrue(verify_package(b,k,"LAB-A",head))
        self.assertFalse(verify_package(b,k,"LAB-B",head))
        self.assertFalse(verify_package(b,k,"LAB-A","0"*64))
        altered=deepcopy(b)
        altered["body"]["cases"][0]["state"]="CLOSED"
        self.assertFalse(verify_package(altered,k,"LAB-A",head))
        with self.assertRaises(PermissionError): package(self.store,self.analyst,k)
