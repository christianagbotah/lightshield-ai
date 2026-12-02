"""PROPOSED analyst feedback and appeal data contracts (simulation-only).

Workstream Z03 (issue #3). These frozen dataclasses are proposed contracts for
recording analyst feedback, false-positive resolutions and appeals against the
policy simulator's assessments. They are pending an agreed integration
contract with the lead; nothing here is persisted, transmitted or enforced
outside the simulator.

Conventions:
- Actor identifiers follow the lab operator pattern ``LAB-USER-*`` (mirrored as
  a string pattern from the existing lab workflow; deliberately not imported).
- Roles mirror the lab roles ANALYST/SUPERVISOR/AUDITOR as plain strings.
- All classes validate on construction and raise ValueError on invalid shapes;
  ``to_dict``/``from_dict`` round-trip losslessly.
- No timestamps or clocks: records are deterministic value objects.
"""
import re
from dataclasses import dataclass, fields

__all__ = [
    "FEEDBACK_ROLES", "ACTOR_ID_PATTERN", "DECISIONS", "APPEAL_OUTCOMES",
    "RESOLUTION_BASES", "RATIONALE_MIN_LENGTH", "RATIONALE_MAX_LENGTH",
    "AnalystFeedback", "AppealRecord", "FalsePositiveResolution",
]

#: Reviewer roles allowed on feedback records (mirrors lightshield.cases lab
#: roles as strings; the workflow module permits only ANALYST/SUPERVISOR).
FEEDBACK_ROLES = ("ANALYST", "SUPERVISOR", "AUDITOR")

#: Actor identifier pattern (mirrors the lab operator id convention).
ACTOR_ID_PATTERN = re.compile(r"LAB-USER-[A-Z0-9-]{1,40}")

#: Analyst decision vocabulary.
DECISIONS = ("CONFIRM_TRUE_POSITIVE", "MARK_FALSE_POSITIVE", "ESCALATE")

#: Appeal outcome vocabulary.
APPEAL_OUTCOMES = ("PENDING", "RESTORED", "UPHELD_FALSE_POSITIVE")

#: Why a false-positive marking was resolved as such.
RESOLUTION_BASES = ("LEGITIMATE_ACTIVITY", "EVIDENCE_INSUFFICIENT", "BENEFICIARY_EXPLAINED", "DETECTION_GAP")

RATIONALE_MIN_LENGTH = 1
RATIONALE_MAX_LENGTH = 2000
EXCEPTION_MAX_LENGTH = 2000


def _require_str(name, value, minimum, maximum):
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if not (minimum <= len(value) <= maximum):
        raise ValueError(f"{name} length must be between {minimum} and {maximum}")
    return value


def _require_non_empty_str(name, value, maximum=64):
    return _require_str(name, value, 1, maximum)


def _require_rationale(value):
    _require_str("rationale", value, RATIONALE_MIN_LENGTH, RATIONALE_MAX_LENGTH)
    if not value.strip():
        raise ValueError("rationale must not be blank")
    return value


def _require_actor_id(name, value):
    if not isinstance(value, str) or not ACTOR_ID_PATTERN.fullmatch(value):
        raise ValueError(f"{name} must match the LAB-USER-* operator pattern")
    return value


def _require_choice(name, value, options):
    if value not in options:
        raise ValueError(f"{name} must be one of: {', '.join(options)}")
    return value


def _require_identifier(name, value, maximum=64):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty identifier")
    return _require_str(name, value, 1, maximum)


@dataclass(frozen=True)
class AnalystFeedback:
    """An analyst's decision record referencing one assessment.

    Fields:
        feedback_id: stable identifier for the feedback record.
        assessment_ref: identifier of the assessed alert this feedback
            references (the assessment's alert_id in the simulator).
        actor_id / role: who produced the feedback (LAB-USER-* pattern;
            role mirrors the lab roles pending an integration contract).
        decision: CONFIRM_TRUE_POSITIVE, MARK_FALSE_POSITIVE or ESCALATE.
        rationale: mandatory, non-blank, bounded human explanation.
        evidence_refs: optional event identifiers supporting the decision.
    """
    feedback_id: str
    assessment_ref: str
    actor_id: str
    role: str
    decision: str
    rationale: str
    evidence_refs: tuple = ()

    def __post_init__(self):
        _require_identifier("feedback_id", self.feedback_id)
        _require_identifier("assessment_ref", self.assessment_ref, 128)
        _require_actor_id("actor_id", self.actor_id)
        _require_choice("role", self.role, FEEDBACK_ROLES)
        _require_choice("decision", self.decision, DECISIONS)
        _require_rationale(self.rationale)
        if not isinstance(self.evidence_refs, (tuple, list)):
            raise ValueError("evidence_refs must be a sequence of identifiers")
        refs = tuple(self.evidence_refs)
        for ref in refs:
            _require_identifier("evidence_refs entry", ref, 128)
        object.__setattr__(self, "evidence_refs", refs)

    def to_dict(self):
        """Plain, JSON-serialisable representation."""
        return {
            "feedback_id": self.feedback_id,
            "assessment_ref": self.assessment_ref,
            "actor_id": self.actor_id,
            "role": self.role,
            "decision": self.decision,
            "rationale": self.rationale,
            "evidence_refs": list(self.evidence_refs),
        }

    @classmethod
    def from_dict(cls, data):
        """Rebuild from a mapping; ValueError on invalid or unknown shapes."""
        _require_mapping_keys(cls, data)
        return cls(
            feedback_id=data.get("feedback_id"),
            assessment_ref=data.get("assessment_ref"),
            actor_id=data.get("actor_id"),
            role=data.get("role"),
            decision=data.get("decision"),
            rationale=data.get("rationale"),
            evidence_refs=tuple(data.get("evidence_refs") or ()),
        )


@dataclass(frozen=True)
class AppealRecord:
    """An appeal against a recorded decision (PROPOSED contract).

    Fields:
        appeal_id: stable identifier of the appeal (kept constant across the
            appeal lifecycle: PENDING when filed, then RESTORED or
            UPHELD_FALSE_POSITIVE when the reviewing supervisor decides).
        original_decision: the decision under appeal (from DECISIONS).
        appellant: actor id filing the appeal.
        reviewing_actor: actor id responsible for deciding the appeal.
        outcome: PENDING, RESTORED or UPHELD_FALSE_POSITIVE.
        rationale: mandatory, non-blank, bounded explanation.
    """
    appeal_id: str
    original_decision: str
    appellant: str
    reviewing_actor: str
    outcome: str
    rationale: str

    def __post_init__(self):
        _require_identifier("appeal_id", self.appeal_id)
        _require_choice("original_decision", self.original_decision, DECISIONS)
        _require_actor_id("appellant", self.appellant)
        _require_actor_id("reviewing_actor", self.reviewing_actor)
        _require_choice("outcome", self.outcome, APPEAL_OUTCOMES)
        _require_rationale(self.rationale)

    def to_dict(self):
        """Plain, JSON-serialisable representation."""
        return {
            "appeal_id": self.appeal_id,
            "original_decision": self.original_decision,
            "appellant": self.appellant,
            "reviewing_actor": self.reviewing_actor,
            "outcome": self.outcome,
            "rationale": self.rationale,
        }

    @classmethod
    def from_dict(cls, data):
        """Rebuild from a mapping; ValueError on invalid or unknown shapes."""
        _require_mapping_keys(cls, data)
        return cls(
            appeal_id=data.get("appeal_id"),
            original_decision=data.get("original_decision"),
            appellant=data.get("appellant"),
            reviewing_actor=data.get("reviewing_actor"),
            outcome=data.get("outcome"),
            rationale=data.get("rationale"),
        )


@dataclass(frozen=True)
class FalsePositiveResolution:
    """Resolution of an alert as a false positive (PROPOSED contract).

    Fields:
        feedback: the AnalystFeedback that marked the alert a false positive
            (its decision must be MARK_FALSE_POSITIVE).
        resolution_basis: why it was resolved as a false positive
            (RESOLUTION_BASES vocabulary).
        policy_exception_proposal: optional bounded text proposing a policy
            exception or revision; an empty string means none is proposed.
    """
    feedback: AnalystFeedback
    resolution_basis: str
    policy_exception_proposal: str = ""

    def __post_init__(self):
        if not isinstance(self.feedback, AnalystFeedback):
            raise ValueError("feedback must be an AnalystFeedback")
        if self.feedback.decision != "MARK_FALSE_POSITIVE":
            raise ValueError("FalsePositiveResolution requires MARK_FALSE_POSITIVE feedback")
        _require_choice("resolution_basis", self.resolution_basis, RESOLUTION_BASES)
        _require_str("policy_exception_proposal", self.policy_exception_proposal, 0, EXCEPTION_MAX_LENGTH)

    def to_dict(self):
        """Plain, JSON-serialisable representation."""
        return {
            "feedback": self.feedback.to_dict(),
            "resolution_basis": self.resolution_basis,
            "policy_exception_proposal": self.policy_exception_proposal,
        }

    @classmethod
    def from_dict(cls, data):
        """Rebuild from a mapping; ValueError on invalid or unknown shapes."""
        _require_mapping_keys(cls, data)
        feedback = data.get("feedback")
        if not isinstance(feedback, AnalystFeedback):
            feedback = AnalystFeedback.from_dict(feedback)
        return cls(
            feedback=feedback,
            resolution_basis=data.get("resolution_basis"),
            policy_exception_proposal=data.get("policy_exception_proposal", ""),
        )


def _require_mapping_keys(cls, data):
    """Strict from_dict contract: a mapping with exactly the declared keys."""
    if not isinstance(data, dict):
        raise ValueError(f"{cls.__name__} payload must be a mapping")
    expected = {f.name for f in fields(cls)}
    given = set(data)
    missing = expected - given
    unknown = given - expected
    if missing:
        raise ValueError(f"{cls.__name__} payload missing keys: {', '.join(sorted(missing))}")
    if unknown:
        raise ValueError(f"{cls.__name__} payload has unknown keys: {', '.join(sorted(unknown))}")
