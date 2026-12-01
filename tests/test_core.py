import unittest
from dataclasses import replace
from copy import deepcopy
from lightshield.core import analyze, scenario, verify_chain
from lightshield.demo import render

class TestDemo(unittest.TestCase):
    def test_scenario(self):
        r = analyze(scenario())
        self.assertEqual(len(r["events"]), 9)
        self.assertEqual({a["rule"] for a in r["alerts"]}, {"AUTH_ANOMALY","CROSS_INSTITUTION","LEDGER_INTEGRITY"})
        self.assertTrue(all(a["status"] == "REVIEW_REQUIRED" for a in r["alerts"]))
        self.assertTrue(verify_chain(r["evidence"], r["head"]))
    def test_tampering(self):
        r = analyze(scenario())
        c = deepcopy(r["evidence"])
        c[0]["event"]["subject"] = "SYN-TAMPER"
        self.assertFalse(verify_chain(c, r["head"]))
        self.assertFalse(verify_chain(r["evidence"][:-1], r["head"]))
    def test_replay(self):
        e = scenario()
        self.assertEqual(analyze(e), analyze(e+e))
        with self.assertRaises(ValueError):
            analyze(e+[replace(e[0], subject="SYN-CONFLICT")])
    def test_unapproved_institution(self):
        with self.assertRaises(ValueError):
            analyze([replace(scenario()[0], institution="REAL-BANK")])
    def test_non_synthetic_identifier(self):
        with self.assertRaises(ValueError):
            analyze([replace(scenario()[0], subject="real-customer")])
    def test_normal(self):
        self.assertEqual(analyze([scenario()[0]])["alerts"], [])
    def test_outside_window(self):
        e = scenario()
        first, second = e[5], replace(e[6], timestamp="2026-12-01T13:30:00+00:00")
        self.assertEqual(analyze([first,second])["alerts"], [])
    def test_html(self):
        html = render(analyze(scenario()))
        self.assertIn("Simulated scenario", html)
        self.assertIn("Content-Security-Policy", html)
        self.assertNotIn("<script", html)
    def test_deterministic(self):
        self.assertEqual(analyze(scenario()), analyze(list(reversed(scenario()))))
