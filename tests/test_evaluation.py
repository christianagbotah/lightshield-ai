"""Tests for the Z02 detection evaluation framework (lightshield.evaluation).

Includes a PINNED REGRESSION BASELINE for the committed corpus. The pinned
numbers assert exactly what the committed detection rules and corpus produce
today. Update them ONLY in a reviewed change that intentionally alters the
detection rules in lightshield/core.py or the committed corpus — this is the
regression tripwire, not a target to optimise.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from lightshield.core import analyze
from lightshield.evaluation import (
    CATEGORIES,
    CorpusError,
    engine,
    metrics,
    run_evaluation,
)
from lightshield.evaluation.runner import run_scenario

REPO_ROOT = Path(__file__).resolve().parents[1]

# --------------------------------------------------------------------------
# Pinned regression baseline for the committed corpus (2026-12-02).
# Honest measured values: 5 false positives (deliberate ambiguous-beneficiary
# cases), 0 missed detections. Update only via reviewed change.
# --------------------------------------------------------------------------
PINNED_OVERALL = {
    "tp": 40, "fp": 5, "fn": 0, "tn": 132,
    "precision": 40 / 45, "recall": 1.0, "f1": 80 / 85,
    "fpr": 5 / 137, "fnr": 0.0,
    "macro_f1": (1.0 + 1.0 + (2 * 14 / 33)) / 3,
}
PINNED_RULES = {
    "AUTH_ANOMALY": {"tp": 17, "fp": 0, "fn": 0, "tn": 42},
    "CROSS_INSTITUTION": {"tp": 14, "fp": 5, "fn": 0, "tn": 40},
    "LEDGER_INTEGRITY": {"tp": 9, "fp": 0, "fn": 0, "tn": 50},
}
PINNED_DEV_RULES = {
    "AUTH_ANOMALY": {"tp": 13, "fp": 0, "fn": 0, "tn": 28},
    "CROSS_INSTITUTION": {"tp": 8, "fp": 3, "fn": 0, "tn": 30},
    "LEDGER_INTEGRITY": {"tp": 7, "fp": 0, "fn": 0, "tn": 34},
}
PINNED_HOLDOUT_RULES = {
    "AUTH_ANOMALY": {"tp": 4, "fp": 0, "fn": 0, "tn": 14},
    "CROSS_INSTITUTION": {"tp": 6, "fp": 2, "fn": 0, "tn": 10},
    "LEDGER_INTEGRITY": {"tp": 2, "fp": 0, "fn": 0, "tn": 16},
}
PINNED_DISCREPANCIES = {
    "EVAL-0029", "EVAL-0030", "EVAL-0031", "EVAL-0034", "EVAL-0059",
}
PINNED_TOTAL_ALERTS = 49
PINNED_DUPLICATE_ALERT_COUNTS = {  # dedup must not multiply alerts
    "EVAL-0035": 1, "EVAL-0036": 1, "EVAL-0037": 1, "EVAL-0038": 2, "EVAL-0039": 1,
}


def make_scenario(sid, category, split, expected, rows, rationale,
                  notes=None, duplicates=None):
    """Build a fully valid scenario dict for in-code mini-corpora."""
    base = datetime(2026, 12, 2, 10, tzinfo=timezone.utc)
    events = []
    for i, (secs, inst, kind, subject, amount) in enumerate(rows):
        events.append({
            "id": f"DEMO-{sid}-{i}",
            "institution": inst,
            "timestamp": (base + timedelta(seconds=secs)).isoformat(),
            "kind": kind,
            "subject": subject,
            "amount_minor": amount,
        })
    for i in duplicates or []:
        events.append(dict(events[i]))
    scenario = {
        "id": sid,
        "name": f"synthetic mini scenario {sid}",
        "category": category,
        "split": split,
        "expected_rules": sorted(expected),
        "author": "Z.ai parallel agent — workstream Z02",
        "created": "2026-12-02",
        "rationale": rationale,
        "events": events,
    }
    if notes:
        scenario["notes"] = notes
    return scenario


def good_scenario(sid="EVAL-9000"):
    """A known-good minimal scenario (3 failures + success -> AUTH_ANOMALY)."""
    return make_scenario(
        sid, "auth_anomaly", "dev", ["AUTH_ANOMALY"],
        [(0, "DEMO-BANK-A", "login_failed", f"SYN-CUST-{sid[-4:]}", 0),
         (60, "DEMO-BANK-A", "login_failed", f"SYN-CUST-{sid[-4:]}", 0),
         (120, "DEMO-BANK-A", "login_failed", f"SYN-CUST-{sid[-4:]}", 0),
         (180, "DEMO-BANK-A", "login_success", f"SYN-CUST-{sid[-4:]}", 0)],
        "Three failures precede the success within ten minutes, meeting the "
        "AUTH_ANOMALY definition.")


class TestCorpusIntegrity(unittest.TestCase):
    """The committed corpus must load, validate and satisfy the policy."""

    @classmethod
    def setUpClass(cls):
        cls.scenarios = engine.load_scenarios()
        cls.by_id = {s["id"]: s for s in cls.scenarios}

    def test_corpus_size_within_policy(self):
        self.assertEqual(len(self.scenarios), 59)
        self.assertGreaterEqual(len(self.scenarios), engine.MIN_SCENARIOS)
        self.assertLessEqual(len(self.scenarios), engine.MAX_SCENARIOS)

    def test_required_fields_and_provenance_present(self):
        for scenario in self.scenarios:
            for field in engine.SCENARIO_FIELDS:
                self.assertIn(field, scenario, scenario["id"])
            self.assertTrue(scenario["name"].strip())
            self.assertTrue(scenario["author"].strip(), scenario["id"])
            self.assertTrue(scenario["created"].strip())
            self.assertRegex(scenario["created"], r"^\d{4}-\d{2}-\d{2}$")
            self.assertGreater(len(scenario["rationale"].strip()), 20,
                               f"{scenario['id']} rationale too thin")

    def test_scenario_ids_unique_and_well_formed(self):
        ids = [s["id"] for s in self.scenarios]
        self.assertEqual(len(ids), len(set(ids)))
        for sid in ids:
            self.assertRegex(sid, r"^EVAL-\d{4}$")

    def test_event_ids_unique_up_to_identical_content(self):
        for scenario in self.scenarios:
            by_id = {}
            for row in scenario["events"]:
                self.assertTrue(row["id"].startswith(f"DEMO-{scenario['id']}-"),
                                f"{scenario['id']} event id {row['id']}")
                content = json.dumps(row, sort_keys=True)
                if row["id"] in by_id:
                    # A repeated id is legal only with byte-identical content
                    # (silent dedup, exercised by the duplicate_event
                    # category); anything else must be rejected by the loader.
                    self.assertEqual(by_id[row["id"]], content,
                                     f"{scenario['id']}: {row['id']} conflicting")
                by_id[row["id"]] = content

    def test_splits_partition_all_scenarios(self):
        splits = [s["split"] for s in self.scenarios]
        self.assertEqual(set(splits), {"dev", "holdout"})
        dev = splits.count("dev")
        holdout = splits.count("holdout")
        self.assertEqual(dev + holdout, len(self.scenarios))
        self.assertGreater(dev, 0)
        self.assertGreater(holdout, 0)
        # Policy: roughly 70% dev / 30% holdout.
        self.assertGreaterEqual(dev / len(splits), 0.6)
        self.assertLessEqual(dev / len(splits), 0.8)

    def test_categories_cover_all_nine_values(self):
        self.assertEqual(set(s["category"] for s in self.scenarios),
                         set(CATEGORIES))
        counts = {}
        for scenario in self.scenarios:
            counts[scenario["category"]] = counts.get(scenario["category"], 0) + 1
        self.assertGreaterEqual(counts["legitimate"], 10)
        self.assertGreaterEqual(counts["auth_anomaly"], 8)
        self.assertGreaterEqual(counts["ledger"], 5)
        self.assertGreaterEqual(counts["ambiguous_beneficiary"], 6)
        self.assertGreaterEqual(counts["duplicate_event"], 4)
        self.assertGreaterEqual(counts["delayed_out_of_order"], 5)
        self.assertGreaterEqual(counts["time_boundary"], 8)
        self.assertGreaterEqual(counts["composite"], 5)

    def test_event_count_sanity(self):
        for scenario in self.scenarios:
            self.assertGreaterEqual(len(scenario["events"]), 1)
            self.assertLessEqual(len(scenario["events"]), 30)
        total = sum(len(s["events"]) for s in self.scenarios)
        self.assertGreaterEqual(total, 150)

    def test_expected_rules_canonical(self):
        for scenario in self.scenarios:
            rules = scenario["expected_rules"]
            self.assertEqual(rules, sorted(rules), scenario["id"])
            self.assertEqual(len(rules), len(set(rules)))
            self.assertTrue(set(rules) <= set(engine.RULES))

    def test_order_independence_pair_produces_identical_outcomes(self):
        first = run_scenario(self.by_id["EVAL-0040"])
        second = run_scenario(self.by_id["EVAL-0044"])
        self.assertEqual(first["observed"], second["observed"])
        self.assertTrue(first["match"] and second["match"])

    def test_duplicate_scenarios_do_not_multiply_alerts(self):
        for sid, expected_count in PINNED_DUPLICATE_ALERT_COUNTS.items():
            outcome = run_scenario(self.by_id[sid])
            self.assertEqual(outcome["alert_count"], expected_count, sid)
            self.assertTrue(outcome["match"], sid)

    def test_loader_rejects_missing_required_field(self):
        scenario = good_scenario()
        del scenario["rationale"]
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_invalid_split(self):
        scenario = good_scenario()
        scenario["split"] = "test"
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_invalid_category(self):
        scenario = good_scenario()
        scenario["category"] = "unknown"
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_duplicate_scenario_id(self):
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([good_scenario(), good_scenario()])

    def test_loader_rejects_unsorted_expected_rules(self):
        scenario = good_scenario()
        scenario["expected_rules"] = ["LEDGER_INTEGRITY", "AUTH_ANOMALY"]
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_conflicting_duplicate_event_id(self):
        scenario = good_scenario()
        clash = dict(scenario["events"][0])
        clash["timestamp"] = "2026-12-02T10:09:00+00:00"
        scenario["events"].append(clash)
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_unknown_event_field(self):
        scenario = good_scenario()
        scenario["events"][0]["extra"] = 1
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_event_failing_core_validation(self):
        scenario = good_scenario()
        scenario["events"][0]["subject"] = "real-customer"
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_event_id_outside_scenario_namespace(self):
        scenario = good_scenario()
        scenario["events"][0]["id"] = "DEMO-EVAL-9999-0"
        with self.assertRaises(CorpusError):
            engine.validate_scenarios([scenario])

    def test_loader_rejects_malformed_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "corpus.json"
            path.write_text("{not json", encoding="utf-8")
            with self.assertRaises(CorpusError):
                engine.load_corpus(path)

    def test_loader_rejects_non_array_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "corpus.json"
            path.write_text(json.dumps({"scenarios": []}), encoding="utf-8")
            with self.assertRaises(CorpusError):
                engine.load_corpus(path)

    def test_corpus_policy_enforces_committed_fixture_bounds(self):
        scenarios = [good_scenario(f"EVAL-90{i:02d}") for i in range(3)]
        # Per-scenario validation succeeds for a mini list...
        engine.validate_scenarios(scenarios)
        # ...but the committed-corpus coverage policy rejects it.
        with self.assertRaises(CorpusError):
            engine.validate_corpus_policy(scenarios)


class TestMetricsMath(unittest.TestCase):
    """Hand-computed metric cases and the zero-denominator policy."""

    def test_safe_div(self):
        self.assertEqual(metrics.safe_div(1, 2), 0.5)
        self.assertIsNone(metrics.safe_div(1, 0))
        self.assertIsNone(metrics.safe_div(0, 0))

    def test_hand_computed_case(self):
        m = metrics.rule_metrics(tp=3, fp=1, fn=2, tn=10)
        self.assertEqual(m["precision"], 0.75)
        self.assertEqual(m["recall"], 0.6)
        self.assertAlmostEqual(m["f1"], 2 * (0.75 * 0.6) / (0.75 + 0.6),
                               places=12)
        self.assertAlmostEqual(m["fpr"], 1 / 11, places=12)
        self.assertAlmostEqual(m["fnr"], 2 / 5, places=12)
        self.assertEqual((m["tp"], m["fp"], m["fn"], m["tn"]), (3, 1, 2, 10))

    def test_zero_denominators_yield_none(self):
        m = metrics.rule_metrics(tp=0, fp=0, fn=0, tn=10)
        self.assertIsNone(m["precision"])
        self.assertIsNone(m["recall"])
        self.assertIsNone(m["f1"])
        self.assertIsNone(m["fnr"])  # fn + tp == 0
        self.assertEqual(m["fpr"], 0.0)
        all_none = metrics.rule_metrics(tp=0, fp=0, fn=0, tn=0)
        for key in ("precision", "recall", "f1", "fpr", "fnr"):
            self.assertIsNone(all_none[key])

    def test_f1_zero_when_no_true_positives(self):
        m = metrics.rule_metrics(tp=0, fp=2, fn=3, tn=4)
        self.assertEqual(m["precision"], 0.0)
        self.assertEqual(m["recall"], 0.0)
        self.assertEqual(m["f1"], 0.0)
        self.assertAlmostEqual(m["fpr"], 2 / 6, places=12)
        self.assertEqual(m["fnr"], 1.0)

    def test_classify_cell(self):
        self.assertEqual(metrics.classify_cell({"A"}, {"A"}, "A"), "tp")
        self.assertEqual(metrics.classify_cell(set(), {"A"}, "A"), "fp")
        self.assertEqual(metrics.classify_cell({"A"}, set(), "A"), "fn")
        self.assertEqual(metrics.classify_cell(set(), set(), "A"), "tn")

    def test_rule_matrix_and_pooled_counts(self):
        pairs = [({"AUTH_ANOMALY"}, {"AUTH_ANOMALY"}),
                 (set(), {"CROSS_INSTITUTION"}),
                 ({"LEDGER_INTEGRITY"}, set())]
        self.assertEqual(metrics.rule_matrix(pairs, "AUTH_ANOMALY"),
                         {"tp": 1, "fp": 0, "fn": 0, "tn": 2})
        self.assertEqual(metrics.rule_matrix(pairs, "CROSS_INSTITUTION"),
                         {"tp": 0, "fp": 1, "fn": 0, "tn": 2})
        self.assertEqual(metrics.rule_matrix(pairs, "LEDGER_INTEGRITY"),
                         {"tp": 0, "fp": 0, "fn": 1, "tn": 2})
        self.assertEqual(metrics.pooled_counts(pairs),
                         {"tp": 1, "fp": 1, "fn": 1, "tn": 6})

    def test_macro_f1(self):
        per_rule = {"a": {"f1": 1.0}, "b": {"f1": None}, "c": {"f1": 0.5}}
        self.assertAlmostEqual(metrics.macro_f1(per_rule), 0.75, places=12)
        self.assertIsNone(metrics.macro_f1({"a": {"f1": None}}))
        self.assertIsNone(metrics.macro_f1({}))

    def test_summarize_shape(self):
        pairs = [({"AUTH_ANOMALY"}, {"AUTH_ANOMALY"})]
        section = metrics.summarize(pairs)
        self.assertEqual(section["scenario_count"], 1)
        self.assertEqual(section["tp"], 1)
        self.assertEqual(section["fn"], 0)
        self.assertEqual(set(section["per_rule"]), set(metrics.RULES))


class TestReport(unittest.TestCase):
    """Shared full-report fixtures for consistency, holdout and pinning."""

    @classmethod
    def setUpClass(cls):
        cls.report = run_evaluation()
        cls.by_id = {s["id"]: s for s in engine.load_scenarios()}


class TestConfusionConsistency(TestReport):
    def test_per_rule_matrix_sums_to_scenario_count(self):
        for section in ("overall", "dev", "holdout"):
            data = self.report[section]
            for rule, matrix in data["per_rule"].items():
                self.assertEqual(sum(matrix[k] for k in ("tp", "fp", "fn", "tn")),
                                 data["scenario_count"], f"{section}/{rule}")

    def test_pooled_equals_sum_across_rules(self):
        for section in ("overall", "dev", "holdout"):
            data = self.report[section]
            for cell in ("tp", "fp", "fn", "tn"):
                pooled = sum(m[cell] for m in data["per_rule"].values())
                self.assertEqual(data[cell], pooled, f"{section}/{cell}")

    def test_dev_plus_holdout_equals_overall(self):
        for cell in ("tp", "fp", "fn", "tn"):
            self.assertEqual(self.report["dev"][cell] + self.report["holdout"][cell],
                             self.report["overall"][cell])
        self.assertEqual(self.report["dev"]["scenario_count"]
                         + self.report["holdout"]["scenario_count"],
                         self.report["overall"]["scenario_count"])

    def test_pooled_recomputable_from_outcomes(self):
        rebuilt = metrics.matrix_from_outcomes(self.report["outcomes"])
        self.assertEqual(rebuilt, {
            "tp": self.report["overall"]["tp"],
            "fp": self.report["overall"]["fp"],
            "fn": self.report["overall"]["fn"],
            "tn": self.report["overall"]["tn"],
        })


class TestHoldoutIntegrity(TestReport):
    def test_holdout_ids_present_and_excluded_from_dev(self):
        corpus_dev = {s["id"] for s in self.by_id.values() if s["split"] == "dev"}
        corpus_holdout = {s["id"] for s in self.by_id.values()
                           if s["split"] == "holdout"}
        self.assertEqual(set(self.report["holdout"]["scenario_ids"]),
                         corpus_holdout)
        self.assertEqual(set(self.report["dev"]["scenario_ids"]), corpus_dev)
        self.assertFalse(corpus_dev & corpus_holdout)
        self.assertEqual(corpus_dev | corpus_holdout, set(self.by_id))

    def test_split_sections_recompute_from_outcomes_only(self):
        for split in ("dev", "holdout"):
            outcomes = [o for o in self.report["outcomes"]
                        if o["split"] == split]
            pairs = [(o["expected"], o["observed"]) for o in outcomes]
            recomputed = metrics.summarize(pairs)
            section = self.report[split]
            self.assertEqual(recomputed["scenario_count"],
                             section["scenario_count"])
            for cell in ("tp", "fp", "fn", "tn"):
                self.assertEqual(recomputed[cell], section[cell],
                                 f"{split}/{cell}")

    def test_holdout_metrics_are_reported_not_tuned(self):
        # Holdout contains the deliberate false positives; the report must
        # show them exactly as measured, never cleaned up.
        holdout = self.report["holdout"]
        self.assertEqual(holdout["scenario_count"], 18)
        self.assertEqual(holdout["fp"], 2)
        self.assertEqual(holdout["fn"], 0)
        self.assertEqual(holdout["recall"], 1.0)
        self.assertLess(holdout["precision"], 1.0)


class TestPinnedBaseline(TestReport):
    """Exact regression baseline for the committed corpus and rules."""

    def test_overall_counts_and_ratios(self):
        overall = self.report["overall"]
        for key, value in PINNED_OVERALL.items():
            self.assertAlmostEqual(overall[key], value, places=12, msg=key)
        for key in ("tp", "fp", "fn", "tn"):
            self.assertEqual(overall[key], PINNED_OVERALL[key], key)

    def test_per_rule_matrices(self):
        for rule, pinned in PINNED_RULES.items():
            matrix = self.report["overall"]["per_rule"][rule]
            for cell, value in pinned.items():
                self.assertEqual(matrix[cell], value, f"{rule}/{cell}")

    def test_dev_and_holdout_matrices(self):
        for split, pinned in (("dev", PINNED_DEV_RULES),
                              ("holdout", PINNED_HOLDOUT_RULES)):
            for rule, cells in pinned.items():
                matrix = self.report[split]["per_rule"][rule]
                for cell, value in cells.items():
                    self.assertEqual(matrix[cell], value,
                                     f"{split}/{rule}/{cell}")

    def test_total_alerts(self):
        total = sum(o["alert_count"] for o in self.report["outcomes"])
        self.assertEqual(total, PINNED_TOTAL_ALERTS)

    def test_discrepancies_are_exactly_the_documented_set(self):
        discrepancies = self.report["discrepancies"]
        self.assertEqual({d["id"] for d in discrepancies},
                         PINNED_DISCREPANCIES)
        for discrepancy in discrepancies:
            # All documented divergences are honest false positives of the
            # ambiguous-beneficiary labeling standard (never relabeled).
            self.assertEqual(set(discrepancy["divergence"]),
                             {"CROSS_INSTITUTION"})
            self.assertIn("false_positive", discrepancy["divergence"]["CROSS_INSTITUTION"])
            # Full provenance must ride along with every divergence.
            for field in ("id", "name", "category", "split", "author",
                          "created", "rationale", "expected", "observed",
                          "observed_alerts"):
                self.assertIn(field, discrepancy)
            self.assertTrue(discrepancy["observed_alerts"])


class TestDeterminism(TestReport):
    def test_repeated_runs_identical_except_latency(self):
        second = run_evaluation()
        first = copy.deepcopy(self.report)
        del first["latency"]
        del second["latency"]
        self.assertEqual(first, second)
        self.assertEqual(json.dumps(first, sort_keys=True),
                         json.dumps(second, sort_keys=True))

    def test_latency_section_has_required_fields(self):
        latency = self.report["latency"]
        self.assertGreaterEqual(latency["repetitions"], 3)
        self.assertEqual(len(latency["per_scenario"]),
                         self.report["corpus"]["scenario_count"])
        for key in ("min_ms", "mean_ms", "median_ms", "max_ms"):
            self.assertIsInstance(latency[key], float)
            self.assertGreaterEqual(latency[key], 0.0)
        self.assertEqual(set(latency["mean_by_category_ms"]),
                         set(CATEGORIES))
        self.assertIn("NOT representative", latency["caveat"])


class TestRunnerMiniCorpus(unittest.TestCase):
    """Runner correctness on in-code scenarios with known outcomes."""

    @classmethod
    def setUpClass(cls):
        cls.tp_scenario = make_scenario(
            "EVAL-9001", "auth_anomaly", "dev", ["AUTH_ANOMALY"],
            [(0, "DEMO-BANK-A", "login_failed", "SYN-CUST-9001", 0),
             (60, "DEMO-BANK-A", "login_failed", "SYN-CUST-9001", 0),
             (120, "DEMO-BANK-A", "login_failed", "SYN-CUST-9001", 0),
             (180, "DEMO-BANK-A", "login_success", "SYN-CUST-9001", 0)],
            "Three failures precede the success within ten minutes.")
        cls.fp_scenario = make_scenario(
            "EVAL-9002", "legitimate", "dev", [],
            [(0, "DEMO-BANK-A", "transfer", "SYN-BEN-9002", 50000),
             (120, "DEMO-MOMO", "transfer", "SYN-BEN-9002", 49000)],
            "Benign same-beneficiary transfers across institutions; the "
            "label is empty, so any alert is an honest false positive.")
        cls.fn_scenario = make_scenario(
            "EVAL-9003", "auth_anomaly", "holdout", ["AUTH_ANOMALY"],
            [(0, "DEMO-BANK-B", "login_failed", "SYN-CUST-9003", 0),
             (60, "DEMO-BANK-B", "login_failed", "SYN-CUST-9003", 0),
             (180, "DEMO-BANK-B", "login_success", "SYN-CUST-9003", 0)],
            "Labelled as a threat to exercise the missed-detection path "
            "even though only two failures precede the success.")
        cls.report = run_evaluation(
            scenarios=[cls.tp_scenario, cls.fp_scenario, cls.fn_scenario],
            repetitions=3)

    def test_exact_outcomes(self):
        by_id = {o["id"]: o for o in self.report["outcomes"]}
        tp = by_id["EVAL-9001"]
        self.assertEqual(tp["observed"], ["AUTH_ANOMALY"])
        self.assertTrue(tp["match"])
        self.assertEqual(tp["classification"]["AUTH_ANOMALY"], "tp")
        self.assertEqual(tp["classification"]["CROSS_INSTITUTION"], "tn")
        self.assertEqual(tp["alert_count"], 1)

        fp = by_id["EVAL-9002"]
        self.assertEqual(fp["observed"], ["CROSS_INSTITUTION"])
        self.assertFalse(fp["match"])
        self.assertEqual(fp["classification"]["CROSS_INSTITUTION"], "fp")
        self.assertEqual(fp["alert_count"], 1)

        fn = by_id["EVAL-9003"]
        self.assertEqual(fn["observed"], [])
        self.assertFalse(fn["match"])
        self.assertEqual(fn["classification"]["AUTH_ANOMALY"], "fn")
        self.assertEqual(fn["alert_count"], 0)

    def test_pooled_counts(self):
        overall = self.report["overall"]
        self.assertEqual((overall["tp"], overall["fp"],
                          overall["fn"], overall["tn"]), (1, 1, 1, 6))
        self.assertEqual(overall["scenario_count"], 3)
        # 3 scenarios x 3 rules = 9 classification cells.
        self.assertEqual(overall["tp"] + overall["fp"]
                         + overall["fn"] + overall["tn"], 9)

    def test_discrepancies_report_both_divergence_kinds(self):
        by_id = {d["id"]: d for d in self.report["discrepancies"]}
        self.assertEqual(set(by_id), {"EVAL-9002", "EVAL-9003"})
        self.assertIn("false_positive",
                      by_id["EVAL-9002"]["divergence"]["CROSS_INSTITUTION"])
        self.assertIn("missed_detection",
                      by_id["EVAL-9003"]["divergence"]["AUTH_ANOMALY"])

    def test_split_sections_of_mini_corpus(self):
        self.assertEqual(self.report["dev"]["scenario_count"], 2)
        self.assertEqual(self.report["holdout"]["scenario_count"], 1)
        self.assertEqual(self.report["holdout"]["tp"], 0)
        self.assertEqual(self.report["holdout"]["fn"], 1)

    def test_runner_rejects_fewer_than_three_repetitions(self):
        with self.assertRaises(ValueError):
            run_evaluation(scenarios=[self.tp_scenario], repetitions=2)

    def test_runner_rejects_invalid_scenarios(self):
        bad = good_scenario()
        del bad["events"]
        with self.assertRaises(CorpusError):
            run_evaluation(scenarios=[bad], repetitions=3)

    def test_runner_uses_core_analyze_unmodified(self):
        # Direct cross-check: the runner's observed set equals what the
        # unmodified production analyze() produces for the same events.
        events = engine.scenario_events(self.tp_scenario)
        expected_observed = sorted({a["rule"] for a in analyze(events)["alerts"]})
        outcome = run_scenario(self.tp_scenario)
        self.assertEqual(outcome["observed"], expected_observed)


class TestCommandLine(unittest.TestCase):
    def test_module_entry_point_prints_valid_report(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        with tempfile.TemporaryDirectory() as tmp:
            completed = subprocess.run(
                [sys.executable, "-m", "lightshield.evaluation"],
                cwd=tmp, env=env, capture_output=True, text=True, timeout=120)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        report = json.loads(completed.stdout)
        for section in ("framework", "corpus", "overall", "dev", "holdout",
                        "outcomes", "discrepancies", "latency", "limitations"):
            self.assertIn(section, report)
        self.assertEqual(report["corpus"]["scenario_count"], 59)
        self.assertEqual(len(report["outcomes"]), 59)

    def test_module_writes_build_artifact_without_failing(self):
        env = dict(os.environ)
        env["PYTHONPATH"] = str(REPO_ROOT) + os.pathsep + env.get("PYTHONPATH", "")
        with tempfile.TemporaryDirectory() as tmp:
            completed = subprocess.run(
                [sys.executable, "-m", "lightshield.evaluation"],
                cwd=tmp, env=env, capture_output=True, text=True, timeout=120)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            artifact = Path(tmp) / "build" / "evaluation-corpus.json"
            self.assertTrue(artifact.exists())
            written = json.loads(artifact.read_text(encoding="utf-8"))
            self.assertEqual(written["corpus"]["scenario_count"], 59)


if __name__ == "__main__":
    unittest.main()
