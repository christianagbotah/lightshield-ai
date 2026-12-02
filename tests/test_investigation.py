import unittest
from lightshield.core import analyze,scenario
from lightshield.investigation import relationship_graph,risk_recommendation

class InvestigationTests(unittest.TestCase):
    def setUp(self):
        self.r=analyze(scenario())
        self.a=next(a for a in self.r["alerts"] if a["rule"]=="CROSS_INSTITUTION")
    def test_evidence_only(self):
        g=relationship_graph(self.r,self.a["id"])
        self.assertEqual({e["evidence_id"] for e in g["edges"]},set(self.a["event_ids"]))
        self.assertEqual(len([n for n in g["nodes"] if n["kind"]=="INSTITUTION"]),2)
        self.assertNotIn("SYN-CLEAN",{n["label"] for n in g["nodes"]})
    def test_unknown_alert(self):
        with self.assertRaises(ValueError): relationship_graph(self.r,"unknown")
    def test_missing_evidence(self):
        self.r["events"]=[]
        with self.assertRaises(ValueError): relationship_graph(self.r,self.a["id"])
    def test_risk_ambiguous(self):
        p=risk_recommendation(self.a,self.r["events"])
        self.assertEqual(p["recommendation"],"REVIEW_CONTEXT")
        self.assertFalse(p["action_executed"])
        self.assertEqual(p["decision"],"HUMAN_REVIEW_REQUIRED")
    def test_critical_reconciliation(self):
        a=next(a for a in self.r["alerts"] if a["rule"]=="LEDGER_INTEGRITY")
        p=risk_recommendation(a,self.r["events"])
        self.assertGreater(p["score"],35)
        self.assertFalse(p["action_executed"])
