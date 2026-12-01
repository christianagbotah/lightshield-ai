import unittest
from lightshield.evaluate import evaluate
class EvaluationTests(unittest.TestCase):
    def test_known_limitations(self):
        r=evaluate()
        self.assertEqual(r["scenario_count"],9)
        self.assertEqual(r["tp"],6)
        self.assertEqual(r["fp"],1)
        self.assertEqual(r["fn"],0)
        self.assertEqual(r["recall"],1)
        self.assertLess(r["precision"],1)
