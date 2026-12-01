import unittest
from copy import deepcopy
from dataclasses import replace
from lightshield.core import scenario, analyze
from lightshield.envelope import sign, verify, LabIngest

class EnvelopeTests(unittest.TestCase):
    def setUp(self):
        self.e = scenario()[0]
        self.keys = {"DEMO-BANK-A": b"a"*32, "DEMO-BANK-B": b"b"*32, "DEMO-MOMO": b"c"*32}
        self.env = sign(self.e, self.keys[self.e.institution])
    def test_valid(self):
        self.assertEqual(verify(self.env, self.keys), self.e)
    def test_tamper(self):
        env = deepcopy(self.env)
        env["event"]["amount_minor"] = 500
        with self.assertRaises(ValueError):
            verify(env, self.keys)
    def test_forged_source(self):
        env = deepcopy(self.env)
        env["source"] = "DEMO-BANK-B"
        with self.assertRaises(ValueError):
            verify(env, self.keys)
    def test_wrong_key(self):
        with self.assertRaises(ValueError):
            verify(self.env, {"DEMO-BANK-A": b"x"*32})
    def test_replay_and_conflict(self):
        ingest = LabIngest(self.keys)
        self.assertEqual(ingest.accept(self.env), self.e)
        self.assertIsNone(ingest.accept(self.env))
        with self.assertRaises(ValueError):
            ingest.accept(sign(replace(self.e, subject="SYN-CONFLICT"), self.keys[self.e.institution]))
    def test_duplicate_keys(self):
        with self.assertRaises(ValueError):
            LabIngest({"DEMO-BANK-A": b"x"*32, "DEMO-BANK-B": b"x"*32})
    def test_boolean_amount(self):
        with self.assertRaises(ValueError):
            sign(replace(self.e, amount_minor=True), self.keys[self.e.institution])
    def test_mixed_scenario(self):
        ingest = LabIngest(self.keys)
        events = [ingest.accept(sign(e, self.keys[e.institution])) for e in scenario()]
        self.assertEqual(analyze(events), analyze(scenario()))

class TenantEnvelopeTests(unittest.TestCase):
    def test_tenant_binding(self):
        from lightshield.envelope import sign_for_tenant,verify_for_tenant
        e=scenario()[0]
        keys={e.institution:b"a"*32}
        env=sign_for_tenant(e,"LAB-A",keys[e.institution])
        self.assertEqual(verify_for_tenant(env,"LAB-A",keys),e)
        with self.assertRaises(ValueError): verify_for_tenant(env,"LAB-B",keys)
        env["tenant"]="LAB-B"
        with self.assertRaises(ValueError): verify_for_tenant(env,"LAB-B",keys)
    def test_legacy_rejected(self):
        from lightshield.envelope import verify_for_tenant
        e=scenario()[0]
        keys={e.institution:b"a"*32}
        with self.assertRaises(ValueError): verify_for_tenant(sign(e,keys[e.institution]),"LAB-A",keys)
