"""Comprehensive tests for the lightshield.policy simulation package (Z03).

Deterministic, stdlib-only. The suite verifies, among other things:
- registry registration/validation semantics,
- the exact documented scoring formula and POL-LAB-1 equivalence with the
  existing LAB-1 triage (lightshield.investigation is imported HERE, in
  tests, which is allowed; the package API itself stays decoupled),
- workflow legality, role enforcement and deterministic records,
- feedback/appeal contract validation,
- comparison and rollback semantics (including input non-mutation),
- the demo CLI.
"""
import json
import subprocess
import sys
import unittest
from copy import deepcopy
from dataclasses import FrozenInstanceError
from hashlib import sha256
from pathlib import Path

from lightshield.core import analyze, scenario
from lightshield.investigation import risk_recommendation
from lightshield.policy import (
    POLICY_LAB_1,
    POLICY_LAB_2,
    ROLE_ANALYST,
    ROLE_SUPERVISOR,
    TERMINAL_STATES,
    TRANSITIONS,
    WORKFLOW_STATES,
    AnalystFeedback,
    AppealRecord,
    FalsePositiveResolution,
    IllegalTransitionError,
    PolicyRegistry,
    PolicyVersion,
    ReviewWorkflow,
    WorkflowActor,
    WorkflowRoleError,
    assess,
    band_for_score,
    compare_policies,
    simulate_rollback,
)

REPO_ROOT = Path(__file__).resolve().parents[1]

ANALYST = WorkflowActor("LAB-USER-ANALYST-1", ROLE_ANALYST)
ANALYST_TWO = WorkflowActor("LAB-USER-ANALYST-2", ROLE_ANALYST)
SUPERVISOR = WorkflowActor("LAB-USER-SUPERVISOR-1", ROLE_SUPERVISOR)

# POL-LAB-1 equivalence contract with lightshield.investigation.risk_recommendation.
EXPECTED_LAB_1 = {
    "AUTH_ANOMALY": (70, "HIGH"),
    "CROSS_INSTITUTION": (35, "MEDIUM"),
    "LEDGER_INTEGRITY": (90, "CRITICAL"),
}
# POL-LAB-2 expected outcomes on the standard scenario.
EXPECTED_LAB_2 = {
    "AUTH_ANOMALY": (79, "CRITICAL"),
    "CROSS_INSTITUTION": (55, "HIGH"),
    "LEDGER_INTEGRITY": (70, "HIGH"),
}


def assert_review_only(test, assessment):
    """Every assessment anywhere in these tests must be review-only."""
    payload = assessment.to_dict() if hasattr(assessment, "to_dict") else assessment
    recommendation = payload["recommendation"]
    test.assertTrue(recommendation["human_review_required"] is True,
                    "human review must always be required")
    test.assertTrue(recommendation["action_executed"] is False,
                    "no action may ever be executed")


class ScenarioMixin:
    """Standard synthetic scenario fixtures (plain dicts)."""

    def setUp(self):
        self.report = analyze(scenario())
        self.events = self.report["events"]
        self.alerts = self.report["alerts"]

    def alert_for(self, rule):
        return next(alert for alert in self.alerts if alert["rule"] == rule)


def make_feedback(feedback_id, alert_id, actor, decision,
                  rationale="Evidence reviewed against the policy factors.",
                  refs=("DEMO-001",)):
    return AnalystFeedback(
        feedback_id=feedback_id,
        assessment_ref=alert_id,
        actor_id=actor.id,
        role=actor.role,
        decision=decision,
        rationale=rationale,
        evidence_refs=refs,
    )


def make_appeal(appeal_id, appellant, reviewer, outcome, original="MARK_FALSE_POSITIVE"):
    return AppealRecord(
        appeal_id=appeal_id,
        original_decision=original,
        appellant=appellant.id,
        reviewing_actor=reviewer.id,
        outcome=outcome,
        rationale="Amount-exposure factor was not weighed in the original marking.",
    )


def make_resolution(alert_id, feedback_actor=ANALYST, basis="LEGITIMATE_ACTIVITY",
                   exception="Propose allowing this beneficiary pattern above the MEDIUM band."):
    feedback = make_feedback("FB-RESOLVE-001", alert_id, feedback_actor, "MARK_FALSE_POSITIVE")
    return FalsePositiveResolution(
        feedback=feedback,
        resolution_basis=basis,
        policy_exception_proposal=exception,
    )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------
class PolicyRegistryTests(unittest.TestCase):
    def _base(self, **overrides):
        data = deepcopy(POLICY_LAB_1.to_dict())
        data["version"] = "POL-TEST-1"
        data.update(overrides)
        return data

    def _policy(self, **overrides):
        return PolicyVersion.from_dict(self._base(**overrides))

    def test_register_and_get(self):
        registry = PolicyRegistry()
        policy = self._policy()
        self.assertIs(registry.register(policy), policy)
        self.assertIs(registry.get("POL-TEST-1"), policy)

    def test_get_unknown_version_raises_key_error(self):
        registry = PolicyRegistry()
        with self.assertRaises(KeyError):
            registry.get("POL-NOPE-1")

    def test_get_non_string_version_raises_value_error(self):
        with self.assertRaises(ValueError):
            PolicyRegistry().get(123)

    def test_duplicate_registration_rejected(self):
        registry = PolicyRegistry()
        registry.register(self._policy())
        with self.assertRaisesRegex(ValueError, "already registered"):
            registry.register(self._policy())

    def test_register_rejects_non_policy_objects(self):
        with self.assertRaises(ValueError):
            PolicyRegistry().register({"version": "POL-X"})

    def test_registered_version_is_immutable(self):
        registry = PolicyRegistry()
        policy = registry.register(self._policy())
        with self.assertRaises(FrozenInstanceError):
            policy.version = "POL-CHANGED"
        with self.assertRaises(TypeError):
            policy.thresholds["MEDIUM"] = 40
        with self.assertRaises(TypeError):
            policy.factor_weights["failure_count"] = 0
        with self.assertRaises(TypeError):
            policy.recommendations["LOW"]["code"] = "OTHER"
        self.assertEqual(registry.get("POL-TEST-1").version, "POL-TEST-1")

    def test_list_preserves_registration_order(self):
        registry = PolicyRegistry()
        first, second, third = self._policy(), self._policy(**{"version": "POL-TEST-2"}), \
            self._policy(**{"version": "POL-TEST-3"})
        registry.register(first)
        registry.register(second)
        registry.register(third)
        self.assertEqual(registry.list(), (first, second, third))
        self.assertEqual(registry.versions(), ("POL-TEST-1", "POL-TEST-2", "POL-TEST-3"))

    def test_latest_returns_most_recently_registered(self):
        registry = PolicyRegistry()
        registry.register(self._policy())
        latest = self._policy(**{"version": "POL-TEST-2"})
        registry.register(latest)
        self.assertIs(registry.latest(), latest)

    def test_latest_on_empty_registry_raises(self):
        with self.assertRaises(ValueError):
            PolicyRegistry().latest()

    def test_invalid_thresholds_non_monotonic_rejected(self):
        thresholds = {"LOW": 0, "MEDIUM": 50, "HIGH": 25, "CRITICAL": 80}
        with self.assertRaisesRegex(ValueError, "strictly increasing"):
            self._policy(thresholds=thresholds)

    def test_invalid_thresholds_out_of_range_rejected(self):
        for bad in ({"LOW": 0, "MEDIUM": 25, "HIGH": 50, "CRITICAL": 101},
                    {"LOW": 0, "MEDIUM": -1, "HIGH": 50, "CRITICAL": 80}):
            with self.assertRaisesRegex(ValueError, "within 0-100"):
                self._policy(thresholds=bad)

    def test_invalid_thresholds_missing_band_rejected(self):
        thresholds = {"LOW": 0, "MEDIUM": 25, "CRITICAL": 80}
        with self.assertRaisesRegex(ValueError, "missing bands: HIGH"):
            self._policy(thresholds=thresholds)

    def test_invalid_thresholds_unknown_band_rejected(self):
        thresholds = {"LOW": 0, "MEDIUM": 25, "HIGH": 50, "CRITICAL": 80, "EXTREME": 95}
        with self.assertRaisesRegex(ValueError, "unknown bands"):
            self._policy(thresholds=thresholds)

    def test_invalid_thresholds_low_must_be_zero(self):
        thresholds = {"LOW": 10, "MEDIUM": 25, "HIGH": 50, "CRITICAL": 80}
        with self.assertRaisesRegex(ValueError, "LOW cutoff must be 0"):
            self._policy(thresholds=thresholds)

    def test_invalid_thresholds_non_integer_rejected(self):
        for bad in (80.5, True, "80", None):
            thresholds = {"LOW": 0, "MEDIUM": 25, "HIGH": 50, "CRITICAL": bad}
            with self.assertRaisesRegex(ValueError, "must be an int"):
                self._policy(thresholds=thresholds)

    def test_invalid_weights_negative_rejected(self):
        weights = dict(POLICY_LAB_1.factor_weights)
        weights["failure_count"] = -5
        with self.assertRaisesRegex(ValueError, "non-negative"):
            self._policy(factor_weights=weights)

    def test_invalid_weights_over_cap_rejected(self):
        weights = dict(POLICY_LAB_1.factor_weights)
        weights["amount_exposure"] = 101
        with self.assertRaisesRegex(ValueError, "cap"):
            self._policy(factor_weights=weights)

    def test_invalid_weights_unknown_factor_rejected(self):
        weights = dict(POLICY_LAB_1.factor_weights)
        weights["mysterious_factor"] = 10
        with self.assertRaisesRegex(ValueError, "unknown factors: mysterious_factor"):
            self._policy(factor_weights=weights)

    def test_invalid_weights_missing_factor_rejected(self):
        weights = {k: v for k, v in POLICY_LAB_1.factor_weights.items() if k != "amount_exposure"}
        with self.assertRaisesRegex(ValueError, "missing factors: amount_exposure"):
            self._policy(factor_weights=weights)

    def test_invalid_weights_boolean_rejected(self):
        weights = dict(POLICY_LAB_1.factor_weights)
        weights["failure_count"] = True
        with self.assertRaisesRegex(ValueError, "number"):
            self._policy(factor_weights=weights)

    def test_invalid_recommendations_missing_band_rejected(self):
        recommendations = deepcopy(POLICY_LAB_1.to_dict())["recommendations"]
        del recommendations["MEDIUM"]
        with self.assertRaisesRegex(ValueError, "missing bands: MEDIUM"):
            self._policy(recommendations=recommendations)

    def test_invalid_recommendation_roles_rejected(self):
        recommendations = deepcopy(POLICY_LAB_1.to_dict())["recommendations"]
        recommendations["LOW"]["required_review_roles"] = ["INTERN"]
        with self.assertRaisesRegex(ValueError, "unknown review role"):
            self._policy(recommendations=recommendations)
        recommendations["LOW"]["required_review_roles"] = []
        with self.assertRaisesRegex(ValueError, "non-empty sequence"):
            self._policy(recommendations=recommendations)

    def test_invalid_recommendation_code_rejected(self):
        recommendations = deepcopy(POLICY_LAB_1.to_dict())["recommendations"]
        recommendations["LOW"]["code"] = "lower_case_code"
        with self.assertRaises(ValueError):
            self._policy(recommendations=recommendations)

    def test_invalid_metadata_rejected(self):
        for overrides in ({"version": ""}, {"version": "pol-lower-3"}, {"version": "X"},
                          {"created": "2026-13-01"}, {"created": "01-01-2026"},
                          {"author": ""}, {"summary": ""}, {"author": None}):
            with self.assertRaises(ValueError):
                self._policy(**overrides)

    def test_default_registry_ships_both_versions_in_order(self):
        from lightshield.policy import default_registry
        registry = default_registry()
        self.assertEqual(registry.versions(), ("POL-LAB-1", "POL-LAB-2"))
        self.assertIs(registry.latest(), POLICY_LAB_2)

    def test_policy_to_dict_from_dict_round_trip(self):
        for policy in (POLICY_LAB_1, POLICY_LAB_2):
            clone = PolicyVersion.from_dict(policy.to_dict())
            self.assertEqual(clone.to_dict(), policy.to_dict())
            self.assertEqual(clone.version, policy.version)


# ---------------------------------------------------------------------------
# Scoring
# ---------------------------------------------------------------------------
class ScoringTests(ScenarioMixin, unittest.TestCase):
    def test_pol_lab_1_matches_existing_lab_1_triage_for_all_rules(self):
        for alert in self.alerts:
            existing = risk_recommendation(alert, self.events)
            assessment = assess(alert, self.events, POLICY_LAB_1)
            assert_review_only(self, assessment)
            self.assertEqual(assessment.score, existing["score"], alert["rule"])
            self.assertEqual(assessment.recommendation.code, existing["recommendation"],
                             alert["rule"])
            self.assertEqual(assessment.band, EXPECTED_LAB_1[alert["rule"]][1])
            self.assertTrue(existing["action_executed"] is False)
            self.assertEqual(existing["decision"], "HUMAN_REVIEW_REQUIRED")

    def test_pol_lab_2_differs_as_documented(self):
        for alert in self.alerts:
            assessment = assess(alert, self.events, POLICY_LAB_2)
            assert_review_only(self, assessment)
            score, band = EXPECTED_LAB_2[alert["rule"]]
            self.assertEqual(assessment.score, score, alert["rule"])
            self.assertEqual(assessment.band, band, alert["rule"])

    def test_assessment_is_deterministic(self):
        for policy in (POLICY_LAB_1, POLICY_LAB_2):
            for alert in self.alerts:
                first = assess(alert, self.events, policy)
                second = assess(alert, list(reversed(self.events)), policy)
                self.assertEqual(first.to_dict(), second.to_dict())
                self.assertEqual(first.digest(), second.digest())
                self.assertEqual(
                    sha256(json.dumps(first.to_dict(), sort_keys=True).encode()).hexdigest(),
                    sha256(json.dumps(second.to_dict(), sort_keys=True).encode()).hexdigest())

    def test_contribution_math_is_exact_for_documented_formula(self):
        for policy in (POLICY_LAB_1, POLICY_LAB_2):
            for alert in self.alerts:
                payload = assess(alert, self.events, policy).to_dict()
                total = 0.0
                for factor in payload["factors"]:
                    total += factor["contribution"]
                self.assertEqual(payload["score"], min(100, max(0, round(total))))
                for factor in payload["factors"]:
                    self.assertEqual(factor["contribution"], factor["weight"] * factor["raw_value"])

    def test_band_boundaries_pol_lab_1(self):
        expectations = ((0, "LOW"), (24, "LOW"), (25, "MEDIUM"), (26, "MEDIUM"),
                        (49, "MEDIUM"), (50, "HIGH"), (51, "HIGH"),
                        (79, "HIGH"), (80, "CRITICAL"), (81, "CRITICAL"), (100, "CRITICAL"))
        for score, band in expectations:
            self.assertEqual(band_for_score(POLICY_LAB_1, score), band, score)

    def test_band_boundaries_pol_lab_2(self):
        expectations = ((0, "LOW"), (29, "LOW"), (30, "MEDIUM"), (54, "MEDIUM"),
                        (55, "HIGH"), (74, "HIGH"), (75, "CRITICAL"), (100, "CRITICAL"))
        for score, band in expectations:
            self.assertEqual(band_for_score(POLICY_LAB_2, score), band, score)

    def test_band_for_score_rejects_invalid_scores(self):
        for bad in (-1, 101, 25.5, "50", None):
            with self.assertRaises(ValueError):
                band_for_score(POLICY_LAB_1, bad)

    def test_unknown_rule_raises_value_error(self):
        alert = dict(self.alert_for("AUTH_ANOMALY"))
        alert["rule"] = "MAGIC_RULE"
        with self.assertRaisesRegex(ValueError, "Unsupported rule"):
            assess(alert, self.events, POLICY_LAB_1)

    def test_missing_evidence_reduces_score_and_sets_review_limited(self):
        alert = self.alert_for("AUTH_ANOMALY")
        complete = assess(alert, self.events, POLICY_LAB_1)
        incomplete_events = [e for e in self.events
                             if e["id"] != alert["event_ids"][-1]]
        reduced = assess(alert, incomplete_events, POLICY_LAB_1)
        assert_review_only(self, reduced)
        self.assertLess(reduced.score, complete.score)
        self.assertTrue(any("REVIEW_LIMITED" in item for item in reduced.limitations),
                        reduced.limitations)
        completeness = next(f for f in reduced.factors if f.name == "evidence_completeness")
        self.assertLess(completeness.raw_value, 1.0)

    def test_unresolvable_evidence_scores_low_with_review_limited(self):
        alert = dict(self.alert_for("LEDGER_INTEGRITY"))
        alert["event_ids"] = ["DEMO-404"]
        assessment = assess(alert, [], POLICY_LAB_1)
        assert_review_only(self, assessment)
        self.assertEqual(assessment.score, 0)
        self.assertEqual(assessment.band, "LOW")
        self.assertTrue(any("REVIEW_LIMITED" in item for item in assessment.limitations))

    def test_every_assessment_is_review_only(self):
        cases = []
        for policy in (POLICY_LAB_1, POLICY_LAB_2):
            for alert in self.alerts:
                cases.append(assess(alert, self.events, policy))
                cases.append(assess(alert, [e for e in self.events[:-1]], policy))
        for assessment in cases:
            assert_review_only(self, assessment)
            self.assertIn("human review", assessment.explanation)
            self.assertIn("no action was executed", assessment.explanation)

    def test_factors_carry_evidence_descriptions_and_rationales(self):
        for alert in self.alerts:
            payload = assess(alert, self.events, POLICY_LAB_1).to_dict()
            self.assertTrue(payload["factors"])
            for factor in payload["factors"]:
                self.assertTrue(factor["description"])
                self.assertTrue(factor["rationale"])
                self.assertIsInstance(factor["evidence_ids"], list)
                # Factors that actually contribute must cite their evidence;
                # zero-contribution factors (e.g. amount_exposure with no
                # amount-bearing evidence) may cite none.
                if factor["contribution"] > 0:
                    self.assertTrue(factor["evidence_ids"], factor["name"])
                self.assertGreaterEqual(factor["raw_value"], 0.0)
                self.assertLessEqual(factor["raw_value"], 1.0)
                self.assertGreaterEqual(factor["weight"], 0)
                self.assertIn(factor["name"], ["failure_count", "failure_to_success_proximity",
                                               "institution_fanout", "amount_exposure",
                                               "beneficiary_ambiguity", "mismatch_presence",
                                               "evidence_completeness"])

    def test_rule_factor_sets_are_rule_specific(self):
        auth = assess(self.alert_for("AUTH_ANOMALY"), self.events, POLICY_LAB_1)
        cross = assess(self.alert_for("CROSS_INSTITUTION"), self.events, POLICY_LAB_1)
        ledger = assess(self.alert_for("LEDGER_INTEGRITY"), self.events, POLICY_LAB_1)
        self.assertEqual([f.name for f in auth.factors],
                         ["failure_count", "failure_to_success_proximity", "evidence_completeness"])
        self.assertEqual([f.name for f in cross.factors],
                         ["institution_fanout", "amount_exposure", "beneficiary_ambiguity",
                          "evidence_completeness"])
        self.assertEqual([f.name for f in ledger.factors],
                         ["mismatch_presence", "amount_exposure", "evidence_completeness"])

    def test_ledger_amount_exposure_contributes_zero_on_standard_scenario(self):
        ledger = assess(self.alert_for("LEDGER_INTEGRITY"), self.events, POLICY_LAB_1)
        exposure = next(f for f in ledger.factors if f.name == "amount_exposure")
        self.assertEqual(exposure.raw_value, 0.0)
        self.assertEqual(exposure.contribution, 0.0)
        self.assertEqual(exposure.evidence_ids, ())

    def test_invalid_alert_shapes_rejected(self):
        base = self.alert_for("AUTH_ANOMALY")
        for mutate in (
            lambda a: a.update(id=""),
            lambda a: a.update(rule=""),
            lambda a: a.pop("reason"),
            lambda a: a.pop("recommended_action"),
            lambda a: a.update(severity="EXTREME"),
            lambda a: a.update(event_ids="DEMO-001"),
            lambda a: a.update(event_ids=[123]),
        ):
            alert = deepcopy(base)
            mutate(alert)
            with self.assertRaises(ValueError):
                assess(alert, self.events, POLICY_LAB_1)
        with self.assertRaises(ValueError):
            assess("not-a-dict", self.events, POLICY_LAB_1)

    def test_invalid_event_shapes_rejected(self):
        base = self.alert_for("AUTH_ANOMALY")
        bad_events = [
            [{"id": "DEMO-001", "institution": "DEMO-BANK-A", "kind": "wire",
              "subject": "SYN-X", "timestamp": "2026-12-01T12:00:00+00:00", "amount_minor": 0}],
            [{"id": "DEMO-001", "institution": "DEMO-BANK-A", "kind": "transfer",
              "subject": "SYN-X", "timestamp": "2026-12-01T12:00:00+00:00", "amount_minor": -1}],
            [{"id": "DEMO-001", "institution": "DEMO-BANK-A", "kind": "transfer",
              "subject": "SYN-X", "timestamp": "not-a-timestamp", "amount_minor": 0}],
            [{"id": "DEMO-001", "institution": "DEMO-BANK-A", "kind": "transfer",
              "subject": "SYN-X", "timestamp": "2026-12-01T12:00:00+00:00", "amount_minor": True}],
        ]
        for events in bad_events:
            with self.assertRaises(ValueError):
                assess(base, events, POLICY_LAB_1)

    def test_conflicting_duplicate_event_identifiers_rejected(self):
        alert = self.alert_for("AUTH_ANOMALY")
        events = deepcopy(self.events)
        events.append(dict(events[0], subject="SYN-CONFLICT"))
        with self.assertRaisesRegex(ValueError, "Conflicting event identifier"):
            assess(alert, events, POLICY_LAB_1)

    def test_assessment_to_dict_shape(self):
        payload = assess(self.alert_for("AUTH_ANOMALY"), self.events, POLICY_LAB_1).to_dict()
        self.assertEqual(sorted(payload), ["alert_id", "band", "explanation", "factors",
                                           "limitations", "policy_version", "recommendation",
                                           "rule", "score", "subject"])
        self.assertEqual(payload["policy_version"], "POL-LAB-1")
        self.assertEqual(payload["rule"], "AUTH_ANOMALY")
        self.assertIsInstance(payload["factors"], list)
        self.assertIsInstance(payload["limitations"], list)


# ---------------------------------------------------------------------------
# Workflow
# ---------------------------------------------------------------------------
class WorkflowTests(unittest.TestCase):
    ALERT_ID = "a" * 16

    def _records_for(self, alert_id=ALERT_ID):
        return {
            "begin_review": make_feedback("FB-001", alert_id, ANALYST, "ESCALATE"),
            "confirm_true_positive": make_feedback("FB-002", alert_id, ANALYST, "CONFIRM_TRUE_POSITIVE"),
            "mark_false_positive": make_feedback("FB-003", alert_id, ANALYST, "MARK_FALSE_POSITIVE"),
            "close_with_proposed_actions": make_feedback("FB-004", alert_id, ANALYST, "CONFIRM_TRUE_POSITIVE"),
            "file_appeal": make_appeal("AP-001", ANALYST_TWO, SUPERVISOR, "PENDING"),
            "restore_for_review": make_appeal("AP-001", ANALYST_TWO, SUPERVISOR, "RESTORED"),
            "reject_appeal": make_appeal("AP-001", ANALYST_TWO, SUPERVISOR, "UPHELD_FALSE_POSITIVE"),
            "resolve_false_positive": make_resolution(alert_id),
        }

    def _drive_to(self, state, alert_id=ALERT_ID):
        workflow = ReviewWorkflow(alert_id)
        records = self._records_for(alert_id)
        if state == "OPEN":
            return workflow
        workflow.begin_review(ANALYST, records["begin_review"])
        if state == "IN_ANALYST_REVIEW":
            return workflow
        if state == "CONFIRMED_TRUE_POSITIVE":
            workflow.confirm_true_positive(ANALYST, records["confirm_true_positive"])
            return workflow
        if state == "CLOSED_WITH_PROPOSED_ACTIONS":
            workflow.confirm_true_positive(ANALYST, records["confirm_true_positive"])
            workflow.close_with_proposed_actions(SUPERVISOR, records["close_with_proposed_actions"])
            return workflow
        if state == "MARKED_FALSE_POSITIVE":
            workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
            return workflow
        if state == "APPEALED":
            workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
            workflow.file_appeal(ANALYST_TWO, records["file_appeal"])
            return workflow
        if state == "RESTORED_FOR_REVIEW":
            workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
            workflow.file_appeal(ANALYST_TWO, records["file_appeal"])
            workflow.restore_for_review(SUPERVISOR, records["restore_for_review"])
            return workflow
        if state == "RESOLVED_FALSE_POSITIVE":
            workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
            workflow.file_appeal(ANALYST_TWO, records["file_appeal"])
            workflow.reject_appeal(SUPERVISOR, records["reject_appeal"])
            return workflow
        raise AssertionError(f"unknown state {state}")

    def test_true_positive_happy_path(self):
        records = self._records_for()
        workflow = ReviewWorkflow(self.ALERT_ID)
        self.assertEqual(workflow.state, "OPEN")
        workflow.begin_review(ANALYST, records["begin_review"])
        self.assertEqual(workflow.state, "IN_ANALYST_REVIEW")
        workflow.confirm_true_positive(ANALYST, records["confirm_true_positive"])
        self.assertEqual(workflow.state, "CONFIRMED_TRUE_POSITIVE")
        workflow.close_with_proposed_actions(SUPERVISOR, records["close_with_proposed_actions"])
        self.assertEqual(workflow.state, "CLOSED_WITH_PROPOSED_ACTIONS")
        self.assertTrue(workflow.is_terminal())
        self.assertEqual(workflow.state_history(),
                         ["OPEN", "IN_ANALYST_REVIEW", "CONFIRMED_TRUE_POSITIVE",
                          "CLOSED_WITH_PROPOSED_ACTIONS"])

    def test_false_positive_appeal_restored_path(self):
        records = self._records_for()
        workflow = ReviewWorkflow(self.ALERT_ID)
        workflow.begin_review(ANALYST, records["begin_review"])
        workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
        workflow.file_appeal(ANALYST_TWO, records["file_appeal"])
        self.assertEqual(workflow.state, "APPEALED")
        workflow.restore_for_review(SUPERVISOR, records["restore_for_review"])
        self.assertEqual(workflow.state, "RESTORED_FOR_REVIEW")
        self.assertTrue(workflow.is_terminal())

    def test_false_positive_appeal_rejected_path(self):
        records = self._records_for()
        workflow = ReviewWorkflow(self.ALERT_ID)
        workflow.begin_review(ANALYST, records["begin_review"])
        workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
        workflow.file_appeal(ANALYST_TWO, records["file_appeal"])
        workflow.reject_appeal(SUPERVISOR, records["reject_appeal"])
        self.assertEqual(workflow.state, "RESOLVED_FALSE_POSITIVE")
        self.assertTrue(workflow.is_terminal())

    def test_false_positive_resolved_without_appeal(self):
        records = self._records_for()
        workflow = ReviewWorkflow(self.ALERT_ID)
        workflow.begin_review(ANALYST, records["begin_review"])
        workflow.mark_false_positive(ANALYST, records["mark_false_positive"])
        workflow.resolve_false_positive(SUPERVISOR, records["resolve_false_positive"])
        self.assertEqual(workflow.state, "RESOLVED_FALSE_POSITIVE")
        self.assertEqual(workflow.records()[-1]["record_kind"], "FALSE_POSITIVE_RESOLUTION")

    def test_all_illegal_transitions_rejected(self):
        legal = {
            "OPEN": {"begin_review"},
            "IN_ANALYST_REVIEW": {"confirm_true_positive", "mark_false_positive"},
            "CONFIRMED_TRUE_POSITIVE": {"close_with_proposed_actions"},
            "MARKED_FALSE_POSITIVE": {"file_appeal", "resolve_false_positive"},
            "APPEALED": {"restore_for_review", "reject_appeal"},
            "RESOLVED_FALSE_POSITIVE": set(),
            "RESTORED_FOR_REVIEW": set(),
            "CLOSED_WITH_PROPOSED_ACTIONS": set(),
        }
        actors = {
            "begin_review": ANALYST,
            "confirm_true_positive": ANALYST,
            "mark_false_positive": ANALYST,
            "close_with_proposed_actions": SUPERVISOR,
            "file_appeal": ANALYST_TWO,
            "restore_for_review": SUPERVISOR,
            "reject_appeal": SUPERVISOR,
            "resolve_false_positive": SUPERVISOR,
        }
        methods = {
            "begin_review": lambda w, a, r: w.begin_review(a, r),
            "confirm_true_positive": lambda w, a, r: w.confirm_true_positive(a, r),
            "mark_false_positive": lambda w, a, r: w.mark_false_positive(a, r),
            "close_with_proposed_actions": lambda w, a, r: w.close_with_proposed_actions(a, r),
            "file_appeal": lambda w, a, r: w.file_appeal(a, r),
            "restore_for_review": lambda w, a, r: w.restore_for_review(a, r),
            "reject_appeal": lambda w, a, r: w.reject_appeal(a, r),
            "resolve_false_positive": lambda w, a, r: w.resolve_false_positive(a, r),
        }
        for state in WORKFLOW_STATES:
            for method, invoke in methods.items():
                if method in legal[state]:
                    continue
                workflow = self._drive_to(state)
                record = self._records_for()[method]
                with self.assertRaises(IllegalTransitionError,
                                       msg=f"{method} from {state} should be illegal"):
                    invoke(workflow, actors[method], record)

    def test_every_declared_transition_pair_is_reachable_and_no_others_exist(self):
        # The transition table in the module is exactly the proposed contract.
        self.assertEqual(
            set(TRANSITIONS),
            {("OPEN", "IN_ANALYST_REVIEW"),
             ("IN_ANALYST_REVIEW", "CONFIRMED_TRUE_POSITIVE"),
             ("IN_ANALYST_REVIEW", "MARKED_FALSE_POSITIVE"),
             ("MARKED_FALSE_POSITIVE", "APPEALED"),
             ("MARKED_FALSE_POSITIVE", "RESOLVED_FALSE_POSITIVE"),
             ("APPEALED", "RESTORED_FOR_REVIEW"),
             ("APPEALED", "RESOLVED_FALSE_POSITIVE"),
             ("CONFIRMED_TRUE_POSITIVE", "CLOSED_WITH_PROPOSED_ACTIONS")})
        self.assertEqual(TERMINAL_STATES, frozenset(
            {"RESOLVED_FALSE_POSITIVE", "RESTORED_FOR_REVIEW", "CLOSED_WITH_PROPOSED_ACTIONS"}))
        # Each declared transition is performable from its declared from-state.
        actors = {
            "begin_review": ANALYST,
            "confirm_true_positive": ANALYST,
            "mark_false_positive": ANALYST,
            "close_with_proposed_actions": SUPERVISOR,
            "file_appeal": ANALYST_TWO,
            "restore_for_review": SUPERVISOR,
            "reject_appeal": SUPERVISOR,
            "resolve_false_positive": SUPERVISOR,
        }
        for (from_state, to_state), spec in TRANSITIONS.items():
            workflow = self._drive_to(from_state)
            record = self._records_for()[spec["method"]]
            getattr(workflow, spec["method"])(actors[spec["method"]], record)
            self.assertEqual(workflow.state, to_state)

    def test_analyst_cannot_close_and_supervisor_cannot_do_analyst_steps(self):
        records = self._records_for()
        # Supervisor attempts the analyst steps from the correct state.
        workflow = self._drive_to("OPEN")
        with self.assertRaises(WorkflowRoleError):
            workflow.begin_review(SUPERVISOR, make_feedback("FB-S1", self.ALERT_ID, SUPERVISOR, "ESCALATE"))
        workflow = self._drive_to("IN_ANALYST_REVIEW")
        with self.assertRaises(WorkflowRoleError):
            workflow.confirm_true_positive(
                SUPERVISOR, make_feedback("FB-S2", self.ALERT_ID, SUPERVISOR, "CONFIRM_TRUE_POSITIVE"))
        with self.assertRaises(WorkflowRoleError):
            workflow.mark_false_positive(
                SUPERVISOR, make_feedback("FB-S3", self.ALERT_ID, SUPERVISOR, "MARK_FALSE_POSITIVE"))
        # Analyst cannot close from the correct state.
        workflow = self._drive_to("CONFIRMED_TRUE_POSITIVE")
        with self.assertRaises(WorkflowRoleError):
            workflow.close_with_proposed_actions(ANALYST, records["close_with_proposed_actions"])

    def test_supervisor_cannot_confirm_true_positive_without_analyst_step(self):
        # From OPEN the state check fires first (no analyst review yet)...
        workflow = ReviewWorkflow(self.ALERT_ID)
        with self.assertRaises(IllegalTransitionError):
            workflow.confirm_true_positive(ANALYST, self._records_for()["confirm_true_positive"])
        # ...and even in IN_ANALYST_REVIEW a supervisor may not confirm.
        workflow = self._drive_to("IN_ANALYST_REVIEW")
        with self.assertRaises(WorkflowRoleError):
            workflow.confirm_true_positive(
                SUPERVISOR, make_feedback("FB-S4", self.ALERT_ID, SUPERVISOR, "CONFIRM_TRUE_POSITIVE"))

    def test_auditor_role_is_rejected(self):
        with self.assertRaises(ValueError):
            WorkflowActor("LAB-USER-AUDITOR-1", "AUDITOR")
        with self.assertRaises(ValueError):
            WorkflowActor("LAB-USER-BAD", "INTERN")

    def test_feedback_with_auditor_role_cannot_drive_transitions(self):
        # Feedback records may carry the AUDITOR role (mirrored lab vocabulary),
        # but the workflow only permits ANALYST/SUPERVISOR operators, and a
        # record must match the acting operator exactly.
        auditor_feedback = AnalystFeedback(
            feedback_id="FB-AUD-1", assessment_ref=self.ALERT_ID,
            actor_id="LAB-USER-AUDITOR-1", role="AUDITOR",
            decision="ESCALATE", rationale="Auditor escalation attempt.")
        workflow = ReviewWorkflow(self.ALERT_ID)
        with self.assertRaises(WorkflowRoleError):
            # An auditor cannot act as a workflow operator at all.
            workflow.begin_review(WorkflowActor("LAB-USER-AUDITOR-1", "SUPERVISOR"),
                                  make_feedback("FB-AUD-2", self.ALERT_ID,
                                                WorkflowActor("LAB-USER-AUDITOR-1", "SUPERVISOR"),
                                                "ESCALATE"))
        with self.assertRaisesRegex(ValueError, "authored by the acting operator"):
            # An analyst operator cannot cite an auditor's record.
            workflow.begin_review(ANALYST, auditor_feedback)

    def test_mandatory_feedback_records_are_enforced(self):
        workflow = ReviewWorkflow(self.ALERT_ID)
        with self.assertRaises(ValueError):
            workflow.begin_review(ANALYST, None)
        with self.assertRaises(ValueError):
            workflow.begin_review(ANALYST, "not-a-record")
        # Wrong decision for the transition.
        with self.assertRaisesRegex(ValueError, "requires decision ESCALATE"):
            workflow.begin_review(ANALYST, make_feedback("FB-X1", self.ALERT_ID, ANALYST,
                                                         "CONFIRM_TRUE_POSITIVE"))
        # Missing mandatory appeal record.
        workflow = self._drive_to("MARKED_FALSE_POSITIVE")
        with self.assertRaises(ValueError):
            workflow.resolve_false_positive(SUPERVISOR, None)
        # Wrong appeal outcome for the transition.
        workflow = self._drive_to("APPEALED")
        with self.assertRaisesRegex(ValueError, "outcome RESTORED"):
            workflow.restore_for_review(SUPERVISOR, make_appeal("AP-X", ANALYST_TWO, SUPERVISOR, "PENDING"))

    def test_feedback_must_reference_the_assessment(self):
        workflow = ReviewWorkflow(self.ALERT_ID)
        with self.assertRaisesRegex(ValueError, "does not reference"):
            workflow.begin_review(ANALYST, make_feedback("FB-R1", "b" * 16, ANALYST, "ESCALATE"))

    def test_feedback_record_must_match_acting_operator(self):
        workflow = ReviewWorkflow(self.ALERT_ID)
        with self.assertRaisesRegex(ValueError, "authored by the acting operator"):
            workflow.begin_review(ANALYST, make_feedback("FB-M1", self.ALERT_ID, ANALYST_TWO, "ESCALATE"))

    def test_operator_cannot_appeal_own_false_positive_marking(self):
        workflow = self._drive_to("MARKED_FALSE_POSITIVE")
        own_appeal = make_appeal("AP-OWN", ANALYST, SUPERVISOR, "PENDING")
        with self.assertRaises(WorkflowRoleError):
            workflow.file_appeal(ANALYST, own_appeal)

    def test_independent_review_required_to_resolve_false_positive(self):
        workflow = self._drive_to("MARKED_FALSE_POSITIVE")
        with self.assertRaisesRegex(WorkflowRoleError, "Independent review required"):
            # A supervisor cannot resolve based on their own analyst-role marking.
            workflow.resolve_false_positive(SUPERVISOR, make_resolution(
                self.ALERT_ID, feedback_actor=SUPERVISOR))

    def test_independent_supervisor_closure_required(self):
        workflow = self._drive_to("CONFIRMED_TRUE_POSITIVE")
        own_confirmation = make_feedback("FB-C1", self.ALERT_ID, SUPERVISOR, "CONFIRM_TRUE_POSITIVE")
        with self.assertRaisesRegex(WorkflowRoleError, "Independent supervisor closure"):
            workflow.close_with_proposed_actions(SUPERVISOR, own_confirmation)

    def test_records_carry_proposed_contract_flag_and_deterministic_ids(self):
        first = self._drive_to("CLOSED_WITH_PROPOSED_ACTIONS")
        second = self._drive_to("CLOSED_WITH_PROPOSED_ACTIONS")
        records = first.records()
        self.assertEqual(records, second.records())
        self.assertEqual(len(records), 3)
        for record in records:
            self.assertIs(record["proposed_contract"], True)
            self.assertEqual(record["alert_id"], self.ALERT_ID)
            self.assertRegex(record["record_id"], "^[0-9a-f]{16}$")
            self.assertIn("simulation-only", record["note"])
        self.assertEqual([r["sequence"] for r in records], [1, 2, 3])
        self.assertEqual([r["from_state"] for r in records],
                         ["OPEN", "IN_ANALYST_REVIEW", "CONFIRMED_TRUE_POSITIVE"])

    def test_records_are_copies_and_workflow_stays_in_memory(self):
        workflow = self._drive_to("IN_ANALYST_REVIEW")
        records = workflow.records()
        records[0]["proposed_contract"] = False
        self.assertIs(workflow.records()[0]["proposed_contract"], True)

    def test_workflow_constructor_rejects_bad_alert_ids(self):
        for bad in ("", "   ", None, 123):
            with self.assertRaises(ValueError):
                ReviewWorkflow(bad)


# ---------------------------------------------------------------------------
# Feedback contracts
# ---------------------------------------------------------------------------
class FeedbackContractTests(unittest.TestCase):
    def _feedback_data(self, **overrides):
        data = {
            "feedback_id": "FB-1",
            "assessment_ref": "a" * 16,
            "actor_id": "LAB-USER-ANALYST-1",
            "role": "ANALYST",
            "decision": "CONFIRM_TRUE_POSITIVE",
            "rationale": "Reviewed the evidence and the policy factors.",
            "evidence_refs": ["DEMO-001", "DEMO-002"],
        }
        data.update(overrides)
        return data

    def test_valid_feedback_round_trips(self):
        feedback = AnalystFeedback.from_dict(self._feedback_data())
        self.assertEqual(feedback.to_dict(), self._feedback_data())
        self.assertEqual(AnalystFeedback.from_dict(feedback.to_dict()), feedback)

    def test_invalid_rationale_rejected(self):
        for bad in ("", "   ", "x" * 2001, None):
            with self.assertRaises(ValueError):
                AnalystFeedback.from_dict(self._feedback_data(rationale=bad))

    def test_invalid_actor_id_rejected(self):
        for bad in ("analyst-1", "USER-1", "LAB-USER-", "LAB-USER-a", ""):
            with self.assertRaises(ValueError):
                AnalystFeedback.from_dict(self._feedback_data(actor_id=bad))

    def test_invalid_role_rejected(self):
        with self.assertRaises(ValueError):
            AnalystFeedback.from_dict(self._feedback_data(role="INTERN"))

    def test_invalid_decision_rejected(self):
        with self.assertRaises(ValueError):
            AnalystFeedback.from_dict(self._feedback_data(decision="MAYBE"))

    def test_invalid_evidence_refs_rejected(self):
        with self.assertRaises(ValueError):
            AnalystFeedback.from_dict(self._feedback_data(evidence_refs=[123]))
        with self.assertRaises(ValueError):
            AnalystFeedback.from_dict(self._feedback_data(evidence_refs=[""]))

    def test_from_dict_rejects_missing_and_unknown_keys(self):
        missing = self._feedback_data()
        del missing["rationale"]
        with self.assertRaises(ValueError):
            AnalystFeedback.from_dict(missing)
        unknown = self._feedback_data(extra="x")
        with self.assertRaises(ValueError):
            AnalystFeedback.from_dict(unknown)

    def test_feedback_is_frozen(self):
        feedback = AnalystFeedback.from_dict(self._feedback_data())
        with self.assertRaises(FrozenInstanceError):
            feedback.decision = "MARK_FALSE_POSITIVE"

    def test_valid_appeal_round_trips(self):
        data = {
            "appeal_id": "AP-1",
            "original_decision": "MARK_FALSE_POSITIVE",
            "appellant": "LAB-USER-ANALYST-2",
            "reviewing_actor": "LAB-USER-SUPERVISOR-1",
            "outcome": "PENDING",
            "rationale": "The marking did not weigh amount exposure.",
        }
        appeal = AppealRecord.from_dict(data)
        self.assertEqual(appeal.to_dict(), data)
        self.assertEqual(AppealRecord.from_dict(appeal.to_dict()), appeal)

    def test_invalid_appeal_shapes_rejected(self):
        base = {
            "appeal_id": "AP-1",
            "original_decision": "MARK_FALSE_POSITIVE",
            "appellant": "LAB-USER-ANALYST-2",
            "reviewing_actor": "LAB-USER-SUPERVISOR-1",
            "outcome": "PENDING",
            "rationale": "x" * 10,
        }
        for bad in ({"outcome": "MYSTERY"}, {"original_decision": "NOPE"},
                    {"appellant": "bad-id"}, {"reviewing_actor": "bad-id"},
                    {"rationale": ""}, {"appeal_id": ""}):
            data = dict(base)
            data.update(bad)
            with self.assertRaises(ValueError):
                AppealRecord.from_dict(data)

    def test_appeal_is_frozen(self):
        appeal = AppealRecord.from_dict({
            "appeal_id": "AP-1", "original_decision": "MARK_FALSE_POSITIVE",
            "appellant": "LAB-USER-ANALYST-2", "reviewing_actor": "LAB-USER-SUPERVISOR-1",
            "outcome": "PENDING", "rationale": "x" * 10})
        with self.assertRaises(FrozenInstanceError):
            appeal.outcome = "RESTORED"

    def test_valid_resolution_round_trips(self):
        feedback = AnalystFeedback.from_dict(self._feedback_data(decision="MARK_FALSE_POSITIVE"))
        resolution = FalsePositiveResolution(
            feedback=feedback, resolution_basis="LEGITIMATE_ACTIVITY",
            policy_exception_proposal="Allow this merchant pattern.")
        payload = resolution.to_dict()
        self.assertEqual(payload["resolution_basis"], "LEGITIMATE_ACTIVITY")
        self.assertEqual(FalsePositiveResolution.from_dict(payload), resolution)

    def test_resolution_requires_false_positive_feedback(self):
        feedback = AnalystFeedback.from_dict(self._feedback_data(decision="CONFIRM_TRUE_POSITIVE"))
        with self.assertRaisesRegex(ValueError, "MARK_FALSE_POSITIVE"):
            FalsePositiveResolution(feedback=feedback, resolution_basis="LEGITIMATE_ACTIVITY")

    def test_invalid_resolution_basis_rejected(self):
        feedback = AnalystFeedback.from_dict(self._feedback_data(decision="MARK_FALSE_POSITIVE"))
        with self.assertRaises(ValueError):
            FalsePositiveResolution(feedback=feedback, resolution_basis="GUT_FEELING")

    def test_resolution_exception_text_is_bounded(self):
        feedback = AnalystFeedback.from_dict(self._feedback_data(decision="MARK_FALSE_POSITIVE"))
        with self.assertRaises(ValueError):
            FalsePositiveResolution(feedback=feedback, resolution_basis="LEGITIMATE_ACTIVITY",
                                    policy_exception_proposal="x" * 2001)
        empty = FalsePositiveResolution(feedback=feedback, resolution_basis="LEGITIMATE_ACTIVITY",
                                        policy_exception_proposal="")
        self.assertEqual(empty.policy_exception_proposal, "")


# ---------------------------------------------------------------------------
# Comparison and rollback
# ---------------------------------------------------------------------------
class ComparisonTests(ScenarioMixin, unittest.TestCase):
    def test_compare_lab_1_vs_lab_2_expected_diffs(self):
        report = compare_policies(POLICY_LAB_1, POLICY_LAB_2, self.alerts, self.events)
        self.assertEqual(report["policy_a"], "POL-LAB-1")
        self.assertEqual(report["policy_b"], "POL-LAB-2")
        by_rule = {entry["rule"]: entry for entry in report["alerts"]}
        self.assertEqual(by_rule["AUTH_ANOMALY"]["score_a"], 70)
        self.assertEqual(by_rule["AUTH_ANOMALY"]["score_b"], 79)
        self.assertEqual((by_rule["AUTH_ANOMALY"]["band_a"], by_rule["AUTH_ANOMALY"]["band_b"]),
                         ("HIGH", "CRITICAL"))
        self.assertEqual((by_rule["CROSS_INSTITUTION"]["score_a"],
                          by_rule["CROSS_INSTITUTION"]["score_b"]), (35, 55))
        self.assertEqual((by_rule["CROSS_INSTITUTION"]["band_a"],
                          by_rule["CROSS_INSTITUTION"]["band_b"]), ("MEDIUM", "HIGH"))
        self.assertEqual((by_rule["LEDGER_INTEGRITY"]["score_a"],
                          by_rule["LEDGER_INTEGRITY"]["score_b"]), (90, 70))
        self.assertEqual((by_rule["LEDGER_INTEGRITY"]["band_a"],
                          by_rule["LEDGER_INTEGRITY"]["band_b"]), ("CRITICAL", "HIGH"))
        self.assertTrue(all(entry["changed"] for entry in report["alerts"]))

    def test_compare_summary_band_migrations_and_deltas(self):
        report = compare_policies(POLICY_LAB_1, POLICY_LAB_2, self.alerts, self.events)
        summary = report["summary"]
        self.assertEqual(summary["alerts_compared"], 3)
        self.assertEqual(summary["alerts_changed"], 3)
        self.assertEqual(summary["band_migrations"],
                         {"CRITICAL->HIGH": 1, "HIGH->CRITICAL": 1, "MEDIUM->HIGH": 1})
        self.assertEqual(summary["score_delta_total"], 9)
        self.assertEqual(summary["score_delta_mean"], 3.0)
        self.assertEqual(summary["recommendation_code_changes"], 3)

    def test_compare_identical_policies_reports_no_changes(self):
        report = compare_policies(POLICY_LAB_1, POLICY_LAB_1, self.alerts, self.events)
        self.assertEqual(report["summary"]["alerts_changed"], 0)
        self.assertEqual(report["summary"]["band_migrations"], {})
        self.assertEqual(report["summary"]["score_delta_total"], 0)
        self.assertTrue(all(entry["delta"] == 0 and not entry["changed"]
                            for entry in report["alerts"]))

    def test_compare_hand_built_assessments(self):
        # Hand-built authentication alert with four failures and a success.
        base = "2026-12-01T12:00:00+00:00"
        events = [
            {"id": "DEMO-HB-1", "institution": "DEMO-BANK-A", "timestamp": base,
             "kind": "login_failed", "subject": "SYN-HAND", "amount_minor": 0},
            {"id": "DEMO-HB-2", "institution": "DEMO-BANK-A",
             "timestamp": "2026-12-01T12:01:00+00:00", "kind": "login_failed",
             "subject": "SYN-HAND", "amount_minor": 0},
            {"id": "DEMO-HB-3", "institution": "DEMO-BANK-A",
             "timestamp": "2026-12-01T12:02:00+00:00", "kind": "login_failed",
             "subject": "SYN-HAND", "amount_minor": 0},
            {"id": "DEMO-HB-4", "institution": "DEMO-BANK-A",
             "timestamp": "2026-12-01T12:03:00+00:00", "kind": "login_failed",
             "subject": "SYN-HAND", "amount_minor": 0},
            {"id": "DEMO-HB-5", "institution": "DEMO-BANK-A",
             "timestamp": "2026-12-01T12:04:00+00:00", "kind": "login_success",
             "subject": "SYN-HAND", "amount_minor": 0},
        ]
        alert = {
            "id": "c" * 16, "rule": "AUTH_ANOMALY", "severity": "HIGH", "subject": "SYN-HAND",
            "institutions": ["DEMO-BANK-A"], "event_ids": [e["id"] for e in events],
            "reason": "Hand-built test alert.", "recommended_action": "Review authentication.",
            "status": "REVIEW_REQUIRED",
        }
        report = compare_policies(POLICY_LAB_1, POLICY_LAB_2, [alert], events)
        entry = report["alerts"][0]
        # 36*1 + 23*1 + 20*1 = 79 under POL-LAB-1; 45 + 30 + 15 = 90 under POL-LAB-2.
        self.assertEqual(entry["score_a"], 79)
        self.assertEqual(entry["score_b"], 90)
        self.assertEqual((entry["band_a"], entry["band_b"]), ("HIGH", "CRITICAL"))
        self.assertEqual(entry["delta"], 11)

    def test_compare_hand_built_cross_institution_amounts(self):
        events = [
            {"id": "DEMO-HC-1", "institution": "DEMO-BANK-A",
             "timestamp": "2026-12-01T12:00:00+00:00", "kind": "transfer",
             "subject": "SYN-SHARED", "amount_minor": 100_000},
            {"id": "DEMO-HC-2", "institution": "DEMO-BANK-B",
             "timestamp": "2026-12-01T12:01:00+00:00", "kind": "transfer",
             "subject": "SYN-SHARED", "amount_minor": 200_000},
            {"id": "DEMO-HC-3", "institution": "DEMO-MOMO",
             "timestamp": "2026-12-01T12:02:00+00:00", "kind": "transfer",
             "subject": "SYN-SHARED", "amount_minor": 300_000},
        ]
        alert = {
            "id": "d" * 16, "rule": "CROSS_INSTITUTION", "severity": "HIGH",
            "subject": "SYN-SHARED", "institutions": ["DEMO-BANK-A", "DEMO-BANK-B", "DEMO-MOMO"],
            "event_ids": [e["id"] for e in events], "reason": "Hand-built test alert.",
            "recommended_action": "Review linked transfers.", "status": "REVIEW_REQUIRED",
        }
        first = assess(alert, events, POLICY_LAB_1)
        second = assess(alert, events, POLICY_LAB_2)
        # Recompute from the documented formula rather than trusting constants.
        def formula(assessment):
            return min(100, max(0, round(sum(f["contribution"] for f in assessment.to_dict()["factors"]))))
        self.assertEqual(first.score, formula(first))
        self.assertEqual(second.score, formula(second))
        self.assertNotEqual(first.score, second.score)
        report = compare_policies(POLICY_LAB_1, POLICY_LAB_2, [alert], events)
        self.assertEqual(report["alerts"][0]["delta"], second.score - first.score)

    def test_compare_does_not_mutate_inputs(self):
        alerts_before = deepcopy(self.alerts)
        events_before = deepcopy(self.events)
        compare_policies(POLICY_LAB_1, POLICY_LAB_2, self.alerts, self.events)
        self.assertEqual(self.alerts, alerts_before)
        self.assertEqual(self.events, events_before)

    def test_rollback_reassesses_under_previous_policy(self):
        report = simulate_rollback("POL-LAB-2", "POL-LAB-1", self.alerts, self.events)
        self.assertTrue(report["simulation_only"])
        self.assertEqual(report["note"],
                         "simulation only: no stored decision, case or policy state is altered")
        self.assertEqual(report["current_version"], "POL-LAB-2")
        self.assertEqual(report["previous_version"], "POL-LAB-1")
        self.assertEqual(report["reassessed_under"], "POL-LAB-1")
        previous = report["assessments_previous_policy"]
        self.assertEqual([a["score"] for a in previous], [70, 35, 90])
        self.assertTrue(all(a["policy_version"] == "POL-LAB-1" for a in previous))
        diffs = {d["rule"]: d for d in report["rollback_diffs"]}
        self.assertEqual((diffs["LEDGER_INTEGRITY"]["score_current"],
                          diffs["LEDGER_INTEGRITY"]["score_previous"]), (70, 90))
        self.assertEqual((diffs["LEDGER_INTEGRITY"]["band_current"],
                          diffs["LEDGER_INTEGRITY"]["band_previous"]), ("HIGH", "CRITICAL"))
        self.assertEqual(diffs["LEDGER_INTEGRITY"]["delta"], 20)
        for assessment in previous:
            self.assertTrue(assessment["recommendation"]["human_review_required"])
            self.assertFalse(assessment["recommendation"]["action_executed"])

    def test_rollback_does_not_mutate_inputs(self):
        alerts_before = deepcopy(self.alerts)
        events_before = deepcopy(self.events)
        simulate_rollback("POL-LAB-2", "POL-LAB-1", self.alerts, self.events)
        self.assertEqual(self.alerts, alerts_before)
        self.assertEqual(self.events, events_before)

    def test_rollback_rejects_identical_versions(self):
        with self.assertRaisesRegex(ValueError, "distinct"):
            simulate_rollback("POL-LAB-1", "POL-LAB-1", self.alerts, self.events)

    def test_rollback_accepts_policy_objects_and_custom_registry(self):
        registry = PolicyRegistry((POLICY_LAB_1, POLICY_LAB_2))
        report = simulate_rollback(POLICY_LAB_2, "POL-LAB-1", self.alerts, self.events,
                                   registry=registry)
        self.assertEqual(report["previous_version"], "POL-LAB-1")

    def test_comparison_by_version_id_uses_default_registry(self):
        report = compare_policies("POL-LAB-1", "POL-LAB-2", self.alerts, self.events)
        self.assertEqual(report["policy_a"], "POL-LAB-1")
        self.assertEqual(report["policy_b"], "POL-LAB-2")

    def test_comparison_rejects_unknown_version_and_bad_inputs(self):
        with self.assertRaises(KeyError):
            compare_policies("POL-NOPE", "POL-LAB-2", self.alerts, self.events)
        with self.assertRaises(ValueError):
            compare_policies(POLICY_LAB_1, POLICY_LAB_2, "not-a-list", self.events)
        with self.assertRaises(ValueError):
            simulate_rollback("POL-LAB-1", "POL-LAB-2", self.alerts, "not-a-list")


# ---------------------------------------------------------------------------
# Demo CLI
# ---------------------------------------------------------------------------
class DemoCliTests(unittest.TestCase):
    def test_cli_prints_valid_json_report(self):
        completed = subprocess.run(
            [sys.executable, "-m", "lightshield.policy", "--no-write"],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        for key in ("mode", "module", "description", "input", "policies", "assessments",
                    "comparison", "workflow_traces", "rollback_simulation", "limitations"):
            self.assertIn(key, payload)
        self.assertEqual(payload["mode"], "SYNTHETIC_ONLY")
        self.assertEqual(payload["module"], "lightshield.policy")
        self.assertEqual(sorted(payload["policies"]), ["POL-LAB-1", "POL-LAB-2"])
        self.assertEqual(sorted(payload["assessments"]), ["POL-LAB-1", "POL-LAB-2"])
        restored = payload["workflow_traces"]["false_positive_appeal_restored"]
        self.assertEqual(restored["final_state"], "RESTORED_FOR_REVIEW")
        self.assertTrue(all(record["proposed_contract"] is True for record in restored["records"]))
        self.assertTrue(payload["rollback_simulation"]["simulation_only"])
        self.assertTrue(payload["limitations"])

    def test_cli_report_is_deterministic(self):
        runs = []
        for _ in range(2):
            completed = subprocess.run(
                [sys.executable, "-m", "lightshield.policy", "--no-write"],
                cwd=REPO_ROOT, capture_output=True, text=True, timeout=120)
            runs.append(completed.stdout)
        self.assertEqual(runs[0], runs[1])


if __name__ == "__main__":
    unittest.main()
