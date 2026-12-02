"""PROPOSED review/appeal workflow state machine (simulation-only).

Workstream Z03 (issue #3). This module simulates how assessed alerts could flow
through analyst review, false-positive marking, appeals and closure. It is a
PROPOSED contract pending an agreed integration with the lead: the state names
and role checks are designed to mirror the existing lab case lifecycle
(lightly, as string constants only - nothing is imported from
``lightshield.cases``).

Hard safety properties:
- The object is in-memory ONLY: no persistence, no I/O, no side effects.
- Every emitted record carries ``"proposed_contract": True``.
- Record identifiers are deterministic digests (no clocks, no randomness):
  identical transition sequences produce identical records.

State diagram::

    OPEN
      | begin_review (ANALYST, ESCALATE feedback)
      v
    IN_ANALYST_REVIEW
      | confirm_true_positive (ANALYST)   | mark_false_positive (ANALYST)
      v                                   v
    CONFIRMED_TRUE_POSITIVE          MARKED_FALSE_POSITIVE
      | close_with_proposed_actions    | file_appeal (ANALYST/SUPERVISOR)
      | (SUPERVISOR, analyst           | resolve_false_positive (SUPERVISOR)
      |  confirmation cited)            v
      v                        +--> APPEALED
    CLOSED_WITH_PROPOSED_ACTIONS     |  restore_for_review (SUPERVISOR)  reject_appeal (SUPERVISOR)
      [terminal]                    v                                    v
                            RESTORED_FOR_REVIEW                 RESOLVED_FALSE_POSITIVE
                              [terminal]                           [terminal]

Terminal states have no outgoing transitions (no re-entry). Every transition
validates, in order: (1) the allowed from-state, (2) the required role, (3) a
mandatory feedback record of the right kind with the right decision/outcome,
authored by the acting operator, referencing this alert, and - where a
supervisor confirms or closes - by a different operator than the analyst whose
record is cited (independent review, mirroring the lab case workflow).
"""
import re
from copy import deepcopy
from dataclasses import dataclass
from typing import Optional

from .feedback import AnalystFeedback, AppealRecord, FalsePositiveResolution
from .policies import digest

__all__ = [
    "ROLE_ANALYST", "ROLE_SUPERVISOR", "WORKFLOW_ROLES", "WORKFLOW_STATES",
    "TERMINAL_STATES", "TRANSITIONS", "WorkflowActor", "ReviewWorkflow",
    "WorkflowError", "IllegalTransitionError", "WorkflowRoleError",
]

#: Required roles (mirrors the lab roles pending an integration contract).
ROLE_ANALYST = "ANALYST"
ROLE_SUPERVISOR = "SUPERVISOR"
WORKFLOW_ROLES = (ROLE_ANALYST, ROLE_SUPERVISOR)

#: All workflow states.
WORKFLOW_STATES = (
    "OPEN",
    "IN_ANALYST_REVIEW",
    "CONFIRMED_TRUE_POSITIVE",
    "MARKED_FALSE_POSITIVE",
    "APPEALED",
    "RESOLVED_FALSE_POSITIVE",
    "RESTORED_FOR_REVIEW",
    "CLOSED_WITH_PROPOSED_ACTIONS",
)

#: States with no outgoing transitions.
TERMINAL_STATES = frozenset({"RESOLVED_FALSE_POSITIVE", "RESTORED_FOR_REVIEW", "CLOSED_WITH_PROPOSED_ACTIONS"})

#: Transition table: (from, to) -> {method, roles, record kind}.
#: Consulted by validation; the public methods below encode it exactly.
TRANSITIONS = {
    ("OPEN", "IN_ANALYST_REVIEW"):
        {"method": "begin_review", "roles": (ROLE_ANALYST,), "record": "ANALYST_FEEDBACK"},
    ("IN_ANALYST_REVIEW", "CONFIRMED_TRUE_POSITIVE"):
        {"method": "confirm_true_positive", "roles": (ROLE_ANALYST,), "record": "ANALYST_FEEDBACK"},
    ("IN_ANALYST_REVIEW", "MARKED_FALSE_POSITIVE"):
        {"method": "mark_false_positive", "roles": (ROLE_ANALYST,), "record": "ANALYST_FEEDBACK"},
    ("MARKED_FALSE_POSITIVE", "APPEALED"):
        {"method": "file_appeal", "roles": (ROLE_ANALYST, ROLE_SUPERVISOR), "record": "APPEAL"},
    ("MARKED_FALSE_POSITIVE", "RESOLVED_FALSE_POSITIVE"):
        {"method": "resolve_false_positive", "roles": (ROLE_SUPERVISOR,), "record": "FALSE_POSITIVE_RESOLUTION"},
    ("APPEALED", "RESTORED_FOR_REVIEW"):
        {"method": "restore_for_review", "roles": (ROLE_SUPERVISOR,), "record": "APPEAL"},
    ("APPEALED", "RESOLVED_FALSE_POSITIVE"):
        {"method": "reject_appeal", "roles": (ROLE_SUPERVISOR,), "record": "APPEAL"},
    ("CONFIRMED_TRUE_POSITIVE", "CLOSED_WITH_PROPOSED_ACTIONS"):
        {"method": "close_with_proposed_actions", "roles": (ROLE_SUPERVISOR,), "record": "ANALYST_FEEDBACK"},
}

_ACTOR_ID_PATTERN = re.compile(r"LAB-USER-[A-Z0-9-]{1,40}")


class WorkflowError(Exception):
    """Base class for workflow simulation errors."""


class IllegalTransitionError(WorkflowError, ValueError):
    """Raised when a transition is not allowed from the current state."""


class WorkflowRoleError(WorkflowError, PermissionError):
    """Raised when the acting operator's role may not perform a transition."""


@dataclass(frozen=True)
class WorkflowActor:
    """Operator performing a workflow transition (PROPOSED local contract)."""

    id: str
    role: str

    def __post_init__(self):
        if not isinstance(self.id, str) or not _ACTOR_ID_PATTERN.fullmatch(self.id):
            raise ValueError("Actor id must match the LAB-USER-* operator pattern")
        if self.role not in WORKFLOW_ROLES:
            raise ValueError("Workflow roles are ANALYST and SUPERVISOR only")


class ReviewWorkflow:
    """In-memory simulation of the proposed review/appeal lifecycle.

    Construct one per alert. All state lives on the object; nothing is
    persisted and no external system is touched. Records emitted by
    transitions are plain dicts with deterministic digest-based identifiers.
    """

    def __init__(self, alert_id: str):
        if not isinstance(alert_id, str) or not alert_id.strip():
            raise ValueError("alert_id must be a non-empty string")
        self._alert_id = alert_id
        self._state = "OPEN"
        self._records = []
        self._false_positive_actor: Optional[str] = None

    @property
    def alert_id(self):
        return self._alert_id

    @property
    def state(self):
        return self._state

    def is_terminal(self):
        """True once the workflow is in a state with no outgoing transitions."""
        return self._state in TERMINAL_STATES

    def records(self):
        """All emitted transition records (deep copies) in order."""
        return deepcopy(self._records)

    def state_history(self):
        """States visited so far, starting at OPEN."""
        return ["OPEN"] + [record["to_state"] for record in self._records]

    # ------------------------------------------------------------------
    # Transition internals
    # ------------------------------------------------------------------
    def _emit(self, actor, from_state, to_state, record_kind, record):
        sequence = len(self._records) + 1
        record_id = digest([
            "lightshield-policy-workflow",
            self._alert_id,
            sequence,
            from_state,
            to_state,
            actor.id,
            actor.role,
            record_kind,
            record.to_dict(),
        ])[:16]
        self._records.append({
            "record_id": record_id,
            "sequence": sequence,
            "alert_id": self._alert_id,
            "from_state": from_state,
            "to_state": to_state,
            "actor_id": actor.id,
            "actor_role": actor.role,
            "record_kind": record_kind,
            "record": record.to_dict(),
            "proposed_contract": True,
            "note": ("PROPOSED contract: simulation-only record; in-memory only; "
                     "no case, decision or policy state is altered."),
        })
        self._state = to_state

    def _require_state(self, expected_from, method):
        if self._state != expected_from:
            raise IllegalTransitionError(
                f"{method} requires state {expected_from}; current state is {self._state}")

    def _require_roles(self, actor, allowed_roles, method):
        if actor.role not in allowed_roles:
            raise WorkflowRoleError(
                f"{method} requires role {' or '.join(allowed_roles)}; "
                f"{actor.id} has role {actor.role}")

    def _require_feedback(self, feedback, *, decision, actor):
        """Validate an ANALYST_FEEDBACK record for the acting operator."""
        if not isinstance(feedback, AnalystFeedback):
            raise ValueError("A mandatory AnalystFeedback record is required")
        if feedback.assessment_ref != self._alert_id:
            raise ValueError("Feedback does not reference this alert's assessment")
        if feedback.decision != decision:
            raise ValueError(f"Transition requires decision {decision}, got {feedback.decision}")
        if feedback.actor_id != actor.id or feedback.role != actor.role:
            raise ValueError("Feedback record must be authored by the acting operator")

    # ------------------------------------------------------------------
    # Transitions
    # ------------------------------------------------------------------
    def begin_review(self, actor, feedback):
        """OPEN -> IN_ANALYST_REVIEW (ANALYST, ESCALATE feedback)."""
        self._require_state("OPEN", "begin_review")
        self._require_roles(actor, (ROLE_ANALYST,), "begin_review")
        self._require_feedback(feedback, decision="ESCALATE", actor=actor)
        self._emit(actor, "OPEN", "IN_ANALYST_REVIEW", "ANALYST_FEEDBACK", feedback)

    def confirm_true_positive(self, actor, feedback):
        """IN_ANALYST_REVIEW -> CONFIRMED_TRUE_POSITIVE (ANALYST)."""
        self._require_state("IN_ANALYST_REVIEW", "confirm_true_positive")
        self._require_roles(actor, (ROLE_ANALYST,), "confirm_true_positive")
        self._require_feedback(feedback, decision="CONFIRM_TRUE_POSITIVE", actor=actor)
        self._emit(actor, "IN_ANALYST_REVIEW", "CONFIRMED_TRUE_POSITIVE", "ANALYST_FEEDBACK", feedback)

    def mark_false_positive(self, actor, feedback):
        """IN_ANALYST_REVIEW -> MARKED_FALSE_POSITIVE (ANALYST)."""
        self._require_state("IN_ANALYST_REVIEW", "mark_false_positive")
        self._require_roles(actor, (ROLE_ANALYST,), "mark_false_positive")
        self._require_feedback(feedback, decision="MARK_FALSE_POSITIVE", actor=actor)
        self._false_positive_actor = feedback.actor_id
        self._emit(actor, "IN_ANALYST_REVIEW", "MARKED_FALSE_POSITIVE", "ANALYST_FEEDBACK", feedback)

    def file_appeal(self, actor, appeal):
        """MARKED_FALSE_POSITIVE -> APPEALED (ANALYST or SUPERVISOR)."""
        self._require_state("MARKED_FALSE_POSITIVE", "file_appeal")
        self._require_roles(actor, (ROLE_ANALYST, ROLE_SUPERVISOR), "file_appeal")
        if not isinstance(appeal, AppealRecord):
            raise ValueError("A mandatory AppealRecord is required")
        if appeal.outcome != "PENDING":
            raise ValueError("Filing an appeal requires outcome PENDING")
        if appeal.appellant != actor.id:
            raise ValueError("Appeal must be filed by the acting operator")
        if appeal.appellant == self._false_positive_actor:
            raise WorkflowRoleError("An operator cannot appeal their own false-positive marking")
        self._emit(actor, "MARKED_FALSE_POSITIVE", "APPEALED", "APPEAL", appeal)

    def restore_for_review(self, actor, appeal):
        """APPEALED -> RESTORED_FOR_REVIEW (SUPERVISOR upholds the appeal)."""
        self._require_state("APPEALED", "restore_for_review")
        self._require_roles(actor, (ROLE_SUPERVISOR,), "restore_for_review")
        if not isinstance(appeal, AppealRecord):
            raise ValueError("A mandatory AppealRecord is required")
        if appeal.outcome != "RESTORED":
            raise ValueError("Restoring for review requires outcome RESTORED")
        if appeal.reviewing_actor != actor.id:
            raise ValueError("Appeal decision must be recorded by the acting supervisor")
        self._emit(actor, "APPEALED", "RESTORED_FOR_REVIEW", "APPEAL", appeal)

    def reject_appeal(self, actor, appeal):
        """APPEALED -> RESOLVED_FALSE_POSITIVE (SUPERVISOR upholds the marking)."""
        self._require_state("APPEALED", "reject_appeal")
        self._require_roles(actor, (ROLE_SUPERVISOR,), "reject_appeal")
        if not isinstance(appeal, AppealRecord):
            raise ValueError("A mandatory AppealRecord is required")
        if appeal.outcome != "UPHELD_FALSE_POSITIVE":
            raise ValueError("Rejecting an appeal requires outcome UPHELD_FALSE_POSITIVE")
        if appeal.reviewing_actor != actor.id:
            raise ValueError("Appeal decision must be recorded by the acting supervisor")
        self._emit(actor, "APPEALED", "RESOLVED_FALSE_POSITIVE", "APPEAL", appeal)

    def resolve_false_positive(self, actor, resolution):
        """MARKED_FALSE_POSITIVE -> RESOLVED_FALSE_POSITIVE (SUPERVISOR).

        The supervisor must cite an analyst's MARK_FALSE_POSITIVE feedback they
        did not author (independent review, mirroring the lab case workflow).
        """
        self._require_state("MARKED_FALSE_POSITIVE", "resolve_false_positive")
        self._require_roles(actor, (ROLE_SUPERVISOR,), "resolve_false_positive")
        if not isinstance(resolution, FalsePositiveResolution):
            raise ValueError("A mandatory FalsePositiveResolution record is required")
        feedback = resolution.feedback
        if feedback.assessment_ref != self._alert_id:
            raise ValueError("Resolution feedback does not reference this alert's assessment")
        if feedback.actor_id == actor.id:
            raise WorkflowRoleError("Independent review required: a supervisor cannot resolve their own marking")
        self._emit(actor, "MARKED_FALSE_POSITIVE", "RESOLVED_FALSE_POSITIVE",
                   "FALSE_POSITIVE_RESOLUTION", resolution)

    def close_with_proposed_actions(self, actor, feedback):
        """CONFIRMED_TRUE_POSITIVE -> CLOSED_WITH_PROPOSED_ACTIONS (SUPERVISOR).

        The closing supervisor must cite an analyst's CONFIRM_TRUE_POSITIVE
        feedback they did not author (independent review).
        """
        self._require_state("CONFIRMED_TRUE_POSITIVE", "close_with_proposed_actions")
        self._require_roles(actor, (ROLE_SUPERVISOR,), "close_with_proposed_actions")
        if not isinstance(feedback, AnalystFeedback):
            raise ValueError("A mandatory AnalystFeedback record is required")
        if feedback.assessment_ref != self._alert_id:
            raise ValueError("Feedback does not reference this alert's assessment")
        if feedback.decision != "CONFIRM_TRUE_POSITIVE":
            raise ValueError("Closure requires a cited CONFIRM_TRUE_POSITIVE feedback")
        if feedback.actor_id == actor.id:
            raise WorkflowRoleError("Independent supervisor closure required: cite an analyst confirmation")
        self._emit(actor, "CONFIRMED_TRUE_POSITIVE", "CLOSED_WITH_PROPOSED_ACTIONS",
                   "ANALYST_FEEDBACK", feedback)
