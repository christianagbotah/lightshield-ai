"""Versioned, review-only risk policy registry (PROPOSED, simulation-only).

Workstream Z03 (issue #3): a standalone, stdlib-only policy registry that ships
two policy versions for the LightShield financial risk policy simulator.

Design contract:
- This module is decoupled from the rest of the LightShield package on purpose.
  It must not import lightshield.* submodules; only ``lightshield.policy.__main__``
  (the demo CLI) may import ``lightshield.core`` to obtain demo inputs.
- Policies are immutable value objects (frozen dataclasses with read-only
  mapping views) describing how an explainable review score is computed.
  A policy never triggers, delays or blocks a financial action; every
  recommendation derived from a policy carries human-review-required
  semantics (see ``lightshield.policy.scoring``).
- Everything here is a PROPOSED contract pending an agreed integration
  contract with the lead: the role names mirror the lab roles used by
  ``lightshield.cases`` (ANALYST/SUPERVISOR/AUDITOR) as plain string
  constants only; nothing is imported from that module.
"""
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import date
from types import MappingProxyType

__all__ = [
    "BANDS", "REVIEW_ROLES", "FACTORS", "RULE_FACTORS", "FACTOR_DESCRIPTIONS",
    "WEIGHT_CAP", "BandRecommendation", "PolicyVersion", "PolicyRegistry",
    "default_registry", "validate_policy", "POLICY_LAB_1", "POLICY_LAB_2",
    "canonical_json", "digest",
]

#: Severity bands, ordered from lowest to highest. Band cutoffs are inclusive
#: at the low edge and exclusive at the high edge (CRITICAL also covers 100).
BANDS = ("LOW", "MEDIUM", "HIGH", "CRITICAL")

#: Review roles mirrored (as strings only) from the lab case workflow in
#: lightshield.cases. They are NOT imported; an integration contract with the
#: lead must confirm the authoritative role source before production use.
REVIEW_ROLES = ("ANALYST", "SUPERVISOR", "AUDITOR")

#: The complete factor vocabulary a policy may weight. Weights for every
#: factor must be declared explicitly (zero weights are allowed and documented).
FACTORS = frozenset({
    "failure_count",
    "failure_to_success_proximity",
    "institution_fanout",
    "amount_exposure",
    "beneficiary_ambiguity",
    "mismatch_presence",
    "evidence_completeness",
})

#: Rule-specific factor sets (fixed order => deterministic factor output).
RULE_FACTORS = {
    "AUTH_ANOMALY": (
        "failure_count",
        "failure_to_success_proximity",
        "evidence_completeness",
    ),
    "CROSS_INSTITUTION": (
        "institution_fanout",
        "amount_exposure",
        "beneficiary_ambiguity",
        "evidence_completeness",
    ),
    "LEDGER_INTEGRITY": (
        "mismatch_presence",
        "amount_exposure",
        "evidence_completeness",
    ),
}

#: Human-readable descriptions of each factor (used verbatim in assessments).
FACTOR_DESCRIPTIONS = {
    "failure_count":
        "Failed authentication attempts in the alert evidence, normalised by a fixed divisor.",
    "failure_to_success_proximity":
        "Whether a successful login closely follows failed attempts in the evidence window.",
    "institution_fanout":
        "Number of distinct institutions observed in the evidence, normalised above one.",
    "amount_exposure":
        "Gross minor-unit value observed in the alert evidence (transfer amounts), normalised against a fixed ceiling.",
    "beneficiary_ambiguity":
        "Constant honesty factor: a shared synthetic beneficiary alone is ambiguous and does not establish wrongdoing.",
    "mismatch_presence":
        "Whether the evidence contains a reported reconciliation mismatch.",
    "evidence_completeness":
        "Fraction of the alert's referenced event identifiers that can be resolved from the supplied events.",
}

#: Documented cap for any single factor weight (validation rejects larger).
WEIGHT_CAP = 100

_VERSION_PATTERN = re.compile(r"[A-Z0-9][A-Z0-9._-]{2,31}")
_RECOMMENDATION_CODE_PATTERN = re.compile(r"[A-Z][A-Z0-9_]{2,63}")


def canonical_json(value):
    """Deterministic JSON serialisation (sorted keys, compact, ASCII only).

    Mirrors the canonical encoding used elsewhere in the lab but is defined
    locally so this package stays standalone (no lightshield imports).
    """
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(value):
    """SHA-256 hex digest of the canonical JSON encoding of ``value``."""
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _require_str(name, value, minimum, maximum):
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string")
    if not (minimum <= len(value) <= maximum):
        raise ValueError(f"{name} length must be between {minimum} and {maximum}")
    return value


@dataclass(frozen=True)
class BandRecommendation:
    """Recommendation attached to one severity band (immutable value object)."""
    code: str
    required_review_roles: tuple
    notes: str

    def __post_init__(self):
        if not isinstance(self.code, str) or not _RECOMMENDATION_CODE_PATTERN.fullmatch(self.code):
            raise ValueError("recommendation code must be UPPER_SNAKE_CASE text")
        if not isinstance(self.required_review_roles, (tuple, list)) or not self.required_review_roles:
            raise ValueError("required_review_roles must be a non-empty sequence")
        seen = set()
        roles = tuple(self.required_review_roles)
        for role in roles:
            if role not in REVIEW_ROLES:
                raise ValueError(f"unknown review role: {role}")
            if role in seen:
                raise ValueError(f"duplicate review role: {role}")
            seen.add(role)
        if not isinstance(self.notes, str):
            raise ValueError("notes must be a string")
        object.__setattr__(self, "required_review_roles", roles)

    def to_dict(self):
        """Plain, JSON-serialisable representation."""
        return {
            "code": self.code,
            "required_review_roles": list(self.required_review_roles),
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValueError("recommendation must be a mapping")
        return cls(
            code=data.get("code"),
            required_review_roles=tuple(data.get("required_review_roles", ())),
            notes=data.get("notes", ""),
        )


def _validate_thresholds(thresholds):
    if not isinstance(thresholds, dict):
        raise ValueError("thresholds must be a mapping of band to cutoff")
    missing = [b for b in BANDS if b not in thresholds]
    if missing:
        raise ValueError(f"thresholds missing bands: {', '.join(missing)}")
    extra = [k for k in thresholds if k not in BANDS]
    if extra:
        raise ValueError(f"thresholds has unknown bands: {', '.join(sorted(extra))}")
    for band in BANDS:
        value = thresholds[band]
        if type(value) is not int:
            raise ValueError(f"threshold for {band} must be an int")
        if not 0 <= value <= 100:
            raise ValueError(f"threshold for {band} must be within 0-100")
    if thresholds["LOW"] != 0:
        raise ValueError("LOW cutoff must be 0 so every score maps to a band")
    if not (thresholds["LOW"] < thresholds["MEDIUM"] < thresholds["HIGH"] < thresholds["CRITICAL"]):
        raise ValueError("band cutoffs must be strictly increasing from LOW to CRITICAL")


def _validate_factor_weights(weights):
    if not isinstance(weights, dict):
        raise ValueError("factor_weights must be a mapping of factor to weight")
    missing = sorted(FACTORS - set(weights))
    if missing:
        raise ValueError(f"factor_weights missing factors: {', '.join(missing)}")
    extra = sorted(set(weights) - FACTORS)
    if extra:
        raise ValueError(f"factor_weights has unknown factors: {', '.join(extra)}")
    for name, value in weights.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"weight for {name} must be a number")
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError(f"weight for {name} must be finite")
        if value < 0:
            raise ValueError(f"weight for {name} must be non-negative")
        if value > WEIGHT_CAP:
            raise ValueError(f"weight for {name} exceeds the documented cap of {WEIGHT_CAP}")


def _validate_recommendations(recommendations):
    if not isinstance(recommendations, dict):
        raise ValueError("recommendations must be a mapping of band to recommendation")
    missing = [b for b in BANDS if b not in recommendations]
    if missing:
        raise ValueError(f"recommendations missing bands: {', '.join(missing)}")
    extra = [k for k in recommendations if k not in BANDS]
    if extra:
        raise ValueError(f"recommendations has unknown bands: {', '.join(sorted(extra))}")
    return {band: (item if isinstance(item, BandRecommendation) else BandRecommendation.from_dict(item))
            for band, item in recommendations.items()}


@dataclass(frozen=True)
class PolicyVersion:
    """Immutable, versioned review policy.

    Fields:
        version: registry identifier, e.g. "POL-LAB-1".
        created: ISO date (``YYYY-MM-DD``). Stored as a fixed string so the
            module stays deterministic; no clock is consulted anywhere.
        author / summary / notes: human-readable provenance.
        thresholds: band -> inclusive low cutoff (LOW..CRITICAL), each 0-100,
            strictly increasing, LOW fixed at 0.
        factor_weights: factor -> weight in [0, WEIGHT_CAP]. Every known factor
            must be declared explicitly (a zero weight is meaningful: "this
            revision does not score that factor").
        recommendations: band -> BandRecommendation (code + required review
            roles + notes). Must cover all four bands.
    """
    version: str
    created: str
    author: str
    summary: str
    thresholds: dict
    factor_weights: dict
    recommendations: dict
    notes: str = ""

    def __post_init__(self):
        _require_str("version", self.version, 1, 64)
        if not _VERSION_PATTERN.fullmatch(self.version):
            raise ValueError("version must use A-Z, 0-9, '.', '_' or '-' (3-32 chars)")
        _require_str("created", self.created, 10, 10)
        try:
            date.fromisoformat(self.created)
        except ValueError:
            raise ValueError("created must be an ISO date (YYYY-MM-DD)") from None
        _require_str("author", self.author, 1, 200)
        _require_str("summary", self.summary, 1, 500)
        _require_str("notes", self.notes, 0, 2000)
        _validate_thresholds(self.thresholds)
        _validate_factor_weights(self.factor_weights)
        recommendations = _validate_recommendations(self.recommendations)
        # Install read-only views so a registered version cannot be mutated
        # through its mapping fields (the dataclass itself is frozen).
        object.__setattr__(self, "thresholds", MappingProxyType({band: int(self.thresholds[band]) for band in BANDS}))
        object.__setattr__(self, "factor_weights", MappingProxyType(dict(self.factor_weights)))
        object.__setattr__(self, "recommendations", MappingProxyType(recommendations))

    def to_dict(self):
        """Plain, JSON-serialisable representation (deep copy, plain dicts)."""
        return {
            "version": self.version,
            "created": self.created,
            "author": self.author,
            "summary": self.summary,
            "thresholds": {band: self.thresholds[band] for band in BANDS},
            "factor_weights": {name: self.factor_weights[name] for name in sorted(self.factor_weights)},
            "recommendations": {band: self.recommendations[band].to_dict() for band in BANDS},
            "notes": self.notes,
        }

    @classmethod
    def from_dict(cls, data):
        if not isinstance(data, dict):
            raise ValueError("policy must be a mapping")
        return cls(
            version=data.get("version"),
            created=data.get("created"),
            author=data.get("author"),
            summary=data.get("summary"),
            thresholds=data.get("thresholds"),
            factor_weights=data.get("factor_weights"),
            recommendations={band: BandRecommendation.from_dict(value)
                             for band, value in (data.get("recommendations") or {}).items()},
            notes=data.get("notes", ""),
        )


def validate_policy(policy):
    """Validate a policy's shape; raise ValueError on any invalid field."""
    if not isinstance(policy, PolicyVersion):
        raise ValueError("policy must be a PolicyVersion")
    # Re-run the value checks (the object is frozen, but be defensive).
    _validate_thresholds(dict(policy.thresholds))
    _validate_factor_weights(dict(policy.factor_weights))
    _validate_recommendations({b: policy.recommendations[b] for b in BANDS})
    return policy


class PolicyRegistry:
    """In-memory registry of immutable policy versions.

    Registration order is stable and defines ``latest()``. Duplicate version
    identifiers are rejected. The registry holds no other state, performs no
    persistence and never mutates a registered version.
    """

    def __init__(self, policies=()):
        self._policies = []
        self._by_version = {}
        for policy in policies:
            self.register(policy)

    def register(self, policy):
        """Validate and register a policy; reject duplicates and invalid shapes."""
        validate_policy(policy)
        if policy.version in self._by_version:
            raise ValueError(f"Policy version already registered: {policy.version}")
        self._by_version[policy.version] = policy
        self._policies.append(policy)
        return policy

    def get(self, version):
        """Return the registered policy for ``version`` (KeyError if unknown)."""
        if not isinstance(version, str):
            raise ValueError("version must be a string")
        try:
            return self._by_version[version]
        except KeyError:
            raise KeyError(f"Unknown policy version: {version}") from None

    def list(self):
        """All registered policies in registration order (stable)."""
        return tuple(self._policies)

    def versions(self):
        """Registered version identifiers in registration order."""
        return tuple(policy.version for policy in self._policies)

    def latest(self):
        """The most recently registered policy (ValueError when empty)."""
        if not self._policies:
            raise ValueError("No policy versions registered")
        return self._policies[-1]


#: Baseline policy. Its scoring reproduces the existing LAB-1 triage exactly:
#: LEDGER_INTEGRITY 90 (CRITICAL), AUTH_ANOMALY 70 (HIGH), CROSS_INSTITUTION 35
#: (MEDIUM) for the standard synthetic scenario, with band-scoped
#: recommendation codes matching lightshield.investigation.risk_recommendation.
POLICY_LAB_1 = PolicyVersion(
    version="POL-LAB-1",
    created="2026-12-02",
    author="LightShield Z03 policy simulator (Lightworld Technologies Ltd.)",
    summary=(
        "Baseline equivalence revision: reproduces the existing LAB-1 triage scores "
        "(LEDGER_INTEGRITY 90/CRITICAL, AUTH_ANOMALY 70/HIGH, CROSS_INSTITUTION 35/MEDIUM) "
        "as an explicit, explainable weighted-factor formula."
    ),
    thresholds={"LOW": 0, "MEDIUM": 25, "HIGH": 50, "CRITICAL": 80},
    factor_weights={
        "failure_count": 36,
        "failure_to_success_proximity": 23,
        "institution_fanout": 10,
        "amount_exposure": 10,
        "beneficiary_ambiguity": 5,
        "mismatch_presence": 70,
        "evidence_completeness": 20,
    },
    recommendations={
        "LOW": BandRecommendation(
            code="LOG_FOR_TREND_REVIEW",
            required_review_roles=("ANALYST",),
            notes="No standard scenario alert reaches this band under POL-LAB-1; trend review only.",
        ),
        "MEDIUM": BandRecommendation(
            code="REVIEW_CONTEXT",
            required_review_roles=("ANALYST",),
            notes="Contextual review; shared synthetic beneficiary evidence alone is ambiguous.",
        ),
        "HIGH": BandRecommendation(
            code="REVIEW_AUTHENTICATION",
            required_review_roles=("ANALYST", "SUPERVISOR"),
            notes="Review authentication evidence and request additional verification.",
        ),
        "CRITICAL": BandRecommendation(
            code="URGENT_MANUAL_RECONCILIATION",
            required_review_roles=("ANALYST", "SUPERVISOR"),
            notes="Urgent manual reconciliation by authorised staff; containment only after human approval.",
        ),
    },
    notes=(
        "Equivalence contract: assessments of the standard scenario alerts must equal the "
        "existing risk_recommendation scores (90/70/35) and its recommendation codes. "
        "amount_exposure contributes 0 for the standard LEDGER_INTEGRITY alert because the "
        "synthetic mismatch event carries no transfer amount; the factor is still reported "
        "for transparency."
    ),
)

#: Proposed revision: heavier amount-exposure weighting, lower static ledger
#: weight, tightened CRITICAL cutoff (75) and a raised MEDIUM cutoff (30).
POLICY_LAB_2 = PolicyVersion(
    version="POL-LAB-2",
    created="2026-12-02",
    author="LightShield Z03 policy simulator (Lightworld Technologies Ltd.)",
    summary=(
        "Proposed revision for comparison/rollback demos: increases amount-exposure weighting, "
        "lowers the static ledger weight, tightens the CRITICAL cutoff to 75 and adds an "
        "auditor to the CRITICAL review set."
    ),
    thresholds={"LOW": 0, "MEDIUM": 30, "HIGH": 55, "CRITICAL": 75},
    factor_weights={
        "failure_count": 45,
        "failure_to_success_proximity": 30,
        "institution_fanout": 25,
        "amount_exposure": 45,
        "beneficiary_ambiguity": 5,
        "mismatch_presence": 55,
        "evidence_completeness": 15,
    },
    recommendations={
        "LOW": BandRecommendation(
            code="LOG_FOR_TREND_REVIEW",
            required_review_roles=("ANALYST",),
            notes="Trend review only; no analyst action beyond monitoring is proposed.",
        ),
        "MEDIUM": BandRecommendation(
            code="REVIEW_CONTEXT",
            required_review_roles=("ANALYST",),
            notes="Contextual review with amount context under the raised MEDIUM cutoff.",
        ),
        "HIGH": BandRecommendation(
            code="REVIEW_AUTHENTICATION",
            required_review_roles=("ANALYST", "SUPERVISOR"),
            notes="Review authentication evidence; supervisor co-signs the review note.",
        ),
        "CRITICAL": BandRecommendation(
            code="URGENT_MANUAL_RECONCILIATION",
            required_review_roles=("ANALYST", "SUPERVISOR", "AUDITOR"),
            notes="Urgent manual reconciliation; CRITICAL now requires an auditor in the review set.",
        ),
    },
    notes=(
        "Demonstrably different from POL-LAB-1: under the standard scenario AUTH_ANOMALY "
        "moves HIGH->CRITICAL (70->79), CROSS_INSTITUTION moves MEDIUM->HIGH (35->55) and "
        "LEDGER_INTEGRITY moves CRITICAL->HIGH (90->70). Exists to power comparison and "
        "rollback simulations only; it is not an approved operating policy."
    ),
)

def default_registry():
    """A fresh registry pre-loaded with the two shipped policy versions."""
    return PolicyRegistry((POLICY_LAB_1, POLICY_LAB_2))
