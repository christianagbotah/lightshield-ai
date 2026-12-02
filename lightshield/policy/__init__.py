"""LightShield financial risk policy simulator (PROPOSED, simulation-only).

Workstream Z03 (issue #3) for Lightworld Technologies Ltd. This package is a
standalone, versioned, review-only policy simulation module:

- versioned policy registry with two shipped policy versions
  (POL-LAB-1 reproducing the existing LAB-1 triage scores, POL-LAB-2 as a
  demonstrably different revision);
- explainable, deterministic scoring with per-factor evidence;
- a proposed review/appeal workflow state machine (in-memory only);
- proposed analyst feedback / false-positive / appeal data contracts;
- policy comparison and rollback simulation.

Safety: everything is simulation-only. No automatic account freezing, no
transaction interception, no operational financial action, no network and no
persistence beyond in-memory objects (the demo CLI may write a JSON report
under the gitignored ``build/`` directory). Every assessment carries
human-review-required semantics with ``action_executed = False``.

Decoupling: the public API accepts plain ``alert``/``event`` dicts and policy
objects. This package imports nothing from the rest of LightShield; only
``lightshield.policy.__main__`` (the demo CLI) may import ``lightshield.core``
to obtain demo inputs.
"""
from .policies import (
    BANDS,
    FACTORS,
    FACTOR_DESCRIPTIONS,
    RULE_FACTORS,
    WEIGHT_CAP,
    BandRecommendation,
    PolicyRegistry,
    PolicyVersion,
    POLICY_LAB_1,
    POLICY_LAB_2,
    REVIEW_ROLES,
    canonical_json,
    default_registry,
    digest,
    validate_policy,
)
from .scoring import (
    AMOUNT_EXPOSURE_CAP_MINOR,
    EVENT_KINDS,
    FactorAssessment,
    Recommendation,
    RiskAssessment,
    REVIEW_LIMITED_FLAG,
    assess,
    band_for_score,
)
from .feedback import (
    ACTOR_ID_PATTERN,
    AnalystFeedback,
    APPEAL_OUTCOMES,
    AppealRecord,
    DECISIONS,
    FalsePositiveResolution,
    FEEDBACK_ROLES,
    RESOLUTION_BASES,
)
from .workflow import (
    ROLE_ANALYST,
    ROLE_SUPERVISOR,
    TERMINAL_STATES,
    TRANSITIONS,
    WORKFLOW_ROLES,
    WORKFLOW_STATES,
    IllegalTransitionError,
    ReviewWorkflow,
    WorkflowActor,
    WorkflowError,
    WorkflowRoleError,
)
from .comparison import compare_policies, simulate_rollback

__all__ = [
    # policies
    "BANDS", "REVIEW_ROLES", "FACTORS", "RULE_FACTORS", "FACTOR_DESCRIPTIONS",
    "WEIGHT_CAP", "BandRecommendation", "PolicyVersion", "PolicyRegistry",
    "default_registry", "validate_policy", "POLICY_LAB_1", "POLICY_LAB_2",
    "canonical_json", "digest",
    # scoring
    "RiskAssessment", "FactorAssessment", "Recommendation", "assess",
    "band_for_score", "AMOUNT_EXPOSURE_CAP_MINOR", "EVENT_KINDS",
    "REVIEW_LIMITED_FLAG",
    # feedback contracts
    "AnalystFeedback", "AppealRecord", "FalsePositiveResolution",
    "FEEDBACK_ROLES", "ACTOR_ID_PATTERN", "DECISIONS", "APPEAL_OUTCOMES",
    "RESOLUTION_BASES",
    # workflow
    "ReviewWorkflow", "WorkflowActor", "ROLE_ANALYST", "ROLE_SUPERVISOR",
    "WORKFLOW_ROLES", "WORKFLOW_STATES", "TERMINAL_STATES", "TRANSITIONS",
    "WorkflowError", "IllegalTransitionError", "WorkflowRoleError",
    # comparison
    "compare_policies", "simulate_rollback",
]

__version__ = "0.1.0"
