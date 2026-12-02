"""Demo CLI: ``python3 -m lightshield.policy``.

Prints a deterministic JSON simulation report to stdout and (unless
``--no-write`` is given) writes the same report to
``build/policy-simulation.json`` (``build/`` is gitignored; never commit
build outputs).

This is the ONLY module in the package allowed to import ``lightshield.core``:
it builds demo inputs from ``analyze(scenario())`` exactly like the rest of the
lab. The report is simulation-only: no stored decision, case or policy state
is altered, and no financial action is executed anywhere.
"""
import json
import sys
from pathlib import Path

from lightshield.core import analyze, scenario  # demo inputs only (allowed here)

from lightshield.policy import (
    POLICY_LAB_1,
    POLICY_LAB_2,
    AnalystFeedback,
    AppealRecord,
    ROLE_ANALYST,
    ROLE_SUPERVISOR,
    ReviewWorkflow,
    WorkflowActor,
    assess,
    compare_policies,
    simulate_rollback,
)

_GLOBAL_LIMITATIONS = (
    "Simulation-only module: illustrative rule factors and weights, not a validated risk model.",
    "Every recommendation requires human review; this module never executes a financial action.",
    "Workflow, feedback and appeal records are PROPOSED contracts pending an integration contract with the lead.",
    "Policies are versioned proposals; POL-LAB-2 is not an approved operating policy.",
    "Report is deterministic (no clocks or randomness); it contains no production readiness claim.",
)


def _feedback(feedback_id, alert_id, actor, decision, rationale, evidence_refs=()):
    return AnalystFeedback(
        feedback_id=feedback_id,
        assessment_ref=alert_id,
        actor_id=actor.id,
        role=actor.role,
        decision=decision,
        rationale=rationale,
        evidence_refs=evidence_refs,
    )


def _restored_appeal_trace(alert, events):
    """OPEN -> ... -> MARKED_FALSE_POSITIVE -> APPEALED -> RESTORED_FOR_REVIEW."""
    analyst_one = WorkflowActor("LAB-USER-ANALYST-1", ROLE_ANALYST)
    analyst_two = WorkflowActor("LAB-USER-ANALYST-2", ROLE_ANALYST)
    supervisor = WorkflowActor("LAB-USER-SUPERVISOR-1", ROLE_SUPERVISOR)
    evidence = tuple(alert["event_ids"])
    workflow = ReviewWorkflow(alert["id"])
    workflow.begin_review(analyst_one, _feedback(
        "FB-RESTORE-001", alert["id"], analyst_one, "ESCALATE",
        "Claiming the cross-institution alert for analyst review under POL-LAB-2.", evidence))
    workflow.mark_false_positive(analyst_one, _feedback(
        "FB-RESTORE-002", alert["id"], analyst_one, "MARK_FALSE_POSITIVE",
        "Both transfers match an expected disbursement pattern for this beneficiary; no supporting "
        "anomaly evidence beyond the shared identifier.", evidence))
    workflow.file_appeal(analyst_two, AppealRecord(
        appeal_id="AP-RESTORE-001",
        original_decision="MARK_FALSE_POSITIVE",
        appellant=analyst_two.id,
        reviewing_actor=supervisor.id,
        outcome="PENDING",
        rationale="The marking ignores the amount-exposure factor; escalating for supervisor review."))
    workflow.restore_for_review(supervisor, AppealRecord(
        appeal_id="AP-RESTORE-001",
        original_decision="MARK_FALSE_POSITIVE",
        appellant=analyst_two.id,
        reviewing_actor=supervisor.id,
        outcome="RESTORED",
        rationale="Appeal upheld: restore for a fresh review that weighs amount exposure."))
    return {
        "description": ("False-positive appeal upheld: the alert is restored for a fresh "
                        "review instead of being dismissed."),
        "final_state": workflow.state,
        "state_history": workflow.state_history(),
        "records": workflow.records(),
        "assessment_under_pol_lab_2": assess(alert, events, POLICY_LAB_2).to_dict(),
    }


def _rejected_appeal_trace(alert):
    """OPEN -> ... -> MARKED_FALSE_POSITIVE -> APPEALED -> RESOLVED_FALSE_POSITIVE."""
    analyst_one = WorkflowActor("LAB-USER-ANALYST-1", ROLE_ANALYST)
    analyst_two = WorkflowActor("LAB-USER-ANALYST-2", ROLE_ANALYST)
    supervisor = WorkflowActor("LAB-USER-SUPERVISOR-1", ROLE_SUPERVISOR)
    evidence = tuple(alert["event_ids"])
    workflow = ReviewWorkflow(alert["id"])
    workflow.begin_review(analyst_one, _feedback(
        "FB-REJECT-001", alert["id"], analyst_one, "ESCALATE",
        "Claiming the alert for analyst review.", evidence))
    workflow.mark_false_positive(analyst_one, _feedback(
        "FB-REJECT-002", alert["id"], analyst_one, "MARK_FALSE_POSITIVE",
        "Benign pattern confirmed with the institution contact; evidence is consistent with "
        "ordinary activity.", evidence))
    workflow.file_appeal(analyst_two, AppealRecord(
        appeal_id="AP-REJECT-001",
        original_decision="MARK_FALSE_POSITIVE",
        appellant=analyst_two.id,
        reviewing_actor=supervisor.id,
        outcome="PENDING",
        rationale="Disagrees with the benign-pattern justification; requesting supervisor review."))
    workflow.reject_appeal(supervisor, AppealRecord(
        appeal_id="AP-REJECT-001",
        original_decision="MARK_FALSE_POSITIVE",
        appellant=analyst_two.id,
        reviewing_actor=supervisor.id,
        outcome="UPHELD_FALSE_POSITIVE",
        rationale="Appeal rejected: the false-positive marking stands."))
    return {
        "description": "False-positive appeal rejected: the marking stands as a resolved false positive.",
        "final_state": workflow.state,
        "state_history": workflow.state_history(),
        "records": workflow.records(),
    }


def _true_positive_closure_trace(alert):
    """OPEN -> IN_ANALYST_REVIEW -> CONFIRMED_TRUE_POSITIVE -> CLOSED_WITH_PROPOSED_ACTIONS."""
    analyst = WorkflowActor("LAB-USER-ANALYST-1", ROLE_ANALYST)
    supervisor = WorkflowActor("LAB-USER-SUPERVISOR-1", ROLE_SUPERVISOR)
    evidence = tuple(alert["event_ids"])
    workflow = ReviewWorkflow(alert["id"])
    workflow.begin_review(analyst, _feedback(
        "FB-CLOSE-001", alert["id"], analyst, "ESCALATE",
        "Claiming the ledger integrity alert for analyst review.", evidence))
    confirmation = _feedback(
        "FB-CLOSE-002", alert["id"], analyst, "CONFIRM_TRUE_POSITIVE",
        "Reconciliation mismatch confirmed against the submitted figures; true positive.", evidence)
    workflow.confirm_true_positive(analyst, confirmation)
    workflow.close_with_proposed_actions(supervisor, confirmation)
    return {
        "description": ("True-positive closure: a supervisor closes with PROPOSED actions "
                        "citing the analyst confirmation (independent review)."),
        "final_state": workflow.state,
        "state_history": workflow.state_history(),
        "records": workflow.records(),
    }


def build_report():
    """Build the deterministic simulation report (no clocks, no randomness)."""
    report = analyze(scenario())
    alerts, events = report["alerts"], report["events"]
    cross = next(alert for alert in alerts if alert["rule"] == "CROSS_INSTITUTION")
    ledger = next(alert for alert in alerts if alert["rule"] == "LEDGER_INTEGRITY")

    policies = (POLICY_LAB_1, POLICY_LAB_2)
    return {
        "mode": "SYNTHETIC_ONLY",
        "module": "lightshield.policy",
        "description": (
            "Deterministic financial risk policy simulation report. PROPOSED contracts; "
            "review-only; no financial action is executed."
        ),
        "input": {
            "source": "lightshield.core.analyze(lightshield.core.scenario())",
            "events": len(events),
            "alerts": len(alerts),
        },
        "policies": {policy.version: policy.to_dict() for policy in policies},
        "assessments": {
            policy.version: [assess(alert, events, policy).to_dict() for alert in alerts]
            for policy in policies
        },
        "comparison": compare_policies(POLICY_LAB_1, POLICY_LAB_2, alerts, events),
        "workflow_traces": {
            "false_positive_appeal_restored": _restored_appeal_trace(cross, events),
            "false_positive_appeal_rejected": _rejected_appeal_trace(cross),
            "true_positive_closure": _true_positive_closure_trace(ledger),
        },
        "rollback_simulation": simulate_rollback("POL-LAB-2", "POL-LAB-1", alerts, events),
        "limitations": list(_GLOBAL_LIMITATIONS),
    }


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    payload = build_report()
    rendered = json.dumps(payload, indent=2)
    if "--no-write" not in argv:
        target = Path("build")
        target.mkdir(exist_ok=True)
        (target / "policy-simulation.json").write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
