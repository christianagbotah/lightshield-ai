import json,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import ThreadPoolExecutor
from lightshield.core import scenario
from lightshield.envelope import sign_for_tenant
from lightshield.store import LabStore,CapacityError,verify_audit
from lightshield.cases import Actor,Cases

class CapacityTests(unittest.TestCase):
    def setUp(self):
        td=tempfile.TemporaryDirectory();self.addCleanup(td.cleanup)
        self.path=Path(td.name)/"lab.sqlite"
        self.keys={"DEMO-BANK-A":b"a"*32,"DEMO-BANK-B":b"b"*32,"DEMO-MOMO":b"c"*32}
    def open(self,**kw):return LabStore(self.path,"LAB-A",self.keys,**kw)
    def envelope(self,i=0):
        e=scenario()[i]
        return sign_for_tenant(e,"LAB-A",self.keys[e.institution])
    def test_event_cap_and_duplicate(self):
        s=self.open(max_events=1);self.addCleanup(s.close)
        self.assertEqual(s.ingest(self.envelope()),"ACCEPTED")
        self.assertEqual(s.ingest(self.envelope()),"DUPLICATE")
        self.assertEqual(s.ingest(self.envelope(1)),"REJECTED:EVENT_CAPACITY")
        self.assertEqual(len(s.events()),1)
    def test_wire_limits_and_duplicate_keys(self):
        s=self.open();self.addCleanup(s.close)
        self.assertEqual(s.ingest_json(b"x"*16385),"REJECTED:SIZE")
        self.assertEqual(s.ingest_json(b'{"version":2,"version":2}'),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(s.ingest_json(json.dumps(self.envelope()).encode()),"ACCEPTED")
        self.assertEqual(len(s.quarantine()),2)
    def test_attempt_budget_persists_and_rollback(self):
        with patch("lightshield.store.time.time",return_value=120):
            s=self.open(attempt_limit=2);self.assertEqual(s.ingest(self.envelope()),"ACCEPTED")
            self.assertEqual(s.ingest(self.envelope()),"DUPLICATE");s.close()
            s=self.open(attempt_limit=2);self.addCleanup(s.close)
            self.assertEqual(s.ingest(self.envelope()),"REJECTED:ATTEMPT_LIMIT")
        with patch("lightshield.store.time.time",return_value=60):
            self.assertEqual(s.ingest(self.envelope()),"REJECTED:ATTEMPT_LIMIT")
        with patch("lightshield.store.time.time",return_value=180):
            self.assertEqual(s.ingest(self.envelope()),"DUPLICATE")
    def test_quarantine_bounded(self):
        s=self.open(max_quarantine=2);self.addCleanup(s.close)
        for _ in range(2):self.assertEqual(s.ingest({}),"REJECTED:INVALID_ENVELOPE")
        self.assertEqual(s.ingest({}),"REJECTED:QUARANTINE_CAPACITY")
        self.assertEqual(len(s.quarantine()),2);self.assertEqual(len(s.audit()),2)
    def test_reserve_preserves_audit_and_fails_closed(self):
        s=self.open(max_audit=4,audit_reserve=2);self.addCleanup(s.close)
        for i in range(2):self.assertEqual(s.ingest(self.envelope(i)),"ACCEPTED")
        self.assertEqual(s.ingest(self.envelope(2)),"REJECTED:AUDIT_CAPACITY")
        with s.transaction():s._audit("TEST",{})
        with s.transaction():s._audit("TEST",{})
        with self.assertRaises(CapacityError):
            with s.transaction():s._audit("TEST",{})
        records=s.audit();self.assertEqual(len(records),4)
        self.assertTrue(verify_audit(records,"LAB-A",records[-1]["hash"]))
    def test_concurrent_connections_enforce_cap(self):
        s=self.open(max_events=2);s.close()
        def ingest(i):
            db=self.open(max_events=2)
            try:return db.ingest(self.envelope(i))
            finally:db.close()
        with ThreadPoolExecutor(max_workers=3) as pool:out=list(pool.map(ingest,range(3)))
        self.assertEqual(out.count("ACCEPTED"),2)
        self.assertEqual(out.count("REJECTED:EVENT_CAPACITY"),1)
    def test_schema_v1_migrates_without_losing_events(self):
        s=self.open();s.ingest(self.envelope())
        s.db.execute("PRAGMA user_version=1");s.close()
        s=self.open();self.addCleanup(s.close)
        self.assertEqual(len(s.events()),1)
        self.assertEqual(s.db.execute("PRAGMA user_version").fetchone()[0],2)
