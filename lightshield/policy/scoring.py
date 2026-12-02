"""Explainable, deterministic risk scoring under a versioned policy.

Workstream Z03 (issue #3). PROPOSED, simulation-only: this module computes an
illustrative review score for synthetic alerts. It never executes, delays or
blocks any financial action; every assessment it produces carries
``human_review_required = True`` and ``action_executed = False``.

Scoring formula (the documented contract; tests verify it exactly)::

    contribution_i = weight_i * raw_value_i      (IEEE-754 double multiply)
    total          = sum(contribution_i)          (fixed factor order per rule)
    score          = clamp(round(total), 0, 100)  (round = built-in round(),
                                                   i.e. nearest int, ties to even;
                                                   clamp = min(100, max(0, x)))
    band           = the unique band B with
                     thresholds[B] <= score < thresholds[next band]
                     (CRITICAL additionally covers score == 100; LOW covers 0
                     because registry validation pins thresholds["LOW"] == 0)

Determinism: identical inputs produce byte-identical output. No clocks, no
randomness, no environment reads; factor order is fixed by RULE_FACTORS and
every factor lists its evidence identifiers in a stable order.

Decoupling: this module accepts plain ``alert`` and ``event`` dicts plus a
``PolicyVersion``-shaped object. It imports nothing from the rest of the
LightShield package. The detection ``severity`` field is advisory only and is
deliberately NOT an input to the score.
"""
from dataclasses import dataclass
from datetime import datetime, timedelta

from .policies import BANDS, FACTOR_DESCRIPTIONS, RULE_FACTORS, digest

__all__ = [
    "RiskAssessment", "FactorAssessment", "Recommendation", "assess",
    "band_for_score", "AMOUNT_EXPOSURE_CAP_MINOR", "FAILURE_COUNT_DIVISOR",
    "FANOUT_DIVISOR", "PROXIMITY_WINDOW_MINUTES", "EVENT_KINDS", "RULE_LIMITATIONS",
    "BASE_LIMITATIONS", "REVIEW_LIMITED_FLAG",
]

#: Normalisation ceiling for amount_exposure: 850,000 minor units (GHS 8,500.00).
#: A fixed synthetic constant; a future revision may move it into the policy.
AMOUNT_EXPOSURE_CAP_MINOR = 850_000

#: Failure counts at or above this divisor contribute the full factor weight.
FAILURE_COUNT_DIVISOR = 4

#: Institution counts at or above one plus this divisor contribute fully.
FANOUT_DIVISOR = 2

#: Maximum gap between a failed attempt and the following successful login
#: (minutes) for the proximity factor to fire (mirrors the detection window).
PROXIMITY_WINDOW_MINUTES = 10

#: Event kinds understood by the factor functions (mirrors lightshield.core
#: KINDS as a local copy; deliberately not imported).
EVENT_KINDS = frozenset({"login_failed", "login_success", "transfer", "ledger_mismatch", "normal"})

#: Marker included in ``limitations`` when evidence is missing.
REVIEW_LIMITED_FLAG = "REVIEW_LIMITED"

BASE_LIMITATIONS = (
    "Synthetic simulation only: illustrative factors and weights, not a validated risk model.",
    "Review-only output: human review is always required and no financial action is executed by this module.",
)

RULE_LIMITATIONS = {
    "AUTH_ANOMALY":
        "A failed-login burst followed by success is a lead for review, not proof of account compromise.",
    "CROSS_INSTITUTION":
        "A shared synthetic beneficiary alone is ambiguous and does not establish wrongdoing.",
    "LEDGER_INTEGRITY":
        "A reported reconciliation mismatch requires manual verification; this score does not inspect ledger state.",
}


@dataclass(frozen=True)
class FactorAssessment:
    """One explainable factor: raw value, weight, contribution, evidence."""
    name: str
    description: str
    raw_value: float
    weight: float
    contribution: float
    evidence_ids: tuple
    rationale: str

    def to_dict(self):
        return {
            "name": self.name,
            "description": self.description,
            "raw_value": self.raw_value,
            "weight": self.weight,
            "contribution": self.contribution,
            "evidence_ids": list(self.evidence_ids),
            "rationale": self.rationale,
        }


@dataclass(frozen=True)
class Recommendation:
    """Review-only recommendation derived from the policy's band mapping.

    Always carries human-review-required semantics; never an executed action.
    """
    code: str
    required_review_roles: tuple
    human_review_required: bool
    action_executed: bool
    notes: str

    def __post_init__(self):
        if self.human_review_required is not True or self.action_executed is not False:
            raise ValueError("Recommendation must be review-only (human review required, no action executed)")

    def to_dict(self):
        return {
            "code": self.code,
            "required_review_roles": list(self.required_review_roles),
            "human_review_required": self.human_review_required,
            "action_executed": self.action_executed,
            "notes": self.notes,
        }


@dataclass(frozen=True)
class RiskAssessment:
    """Full explainable assessment of one alert under one policy version."""
    policy_version: str
    alert_id: str
    subject: str
    rule: str
    score: int
    band: str
    factors: tuple
    explanation: str
    recommendation: Recommendation
    limitations: tuple

    def to_dict(self):
        return {
            "policy_version": self.policy_version,
            "alert_id": self.alert_id,
            "subject": self.subject,
            "rule": self.rule,
            "score": self.score,
            "band": self.band,
            "factors": [factor.to_dict() for factor in self.factors],
            "explanation": self.explanation,
            "recommendation": self.recommendation.to_dict(),
            "limitations": list(self.limitations),
        }

    def digest(self):
        """Deterministic digest of the serialised assessment."""
        return digest(self.to_dict())


def band_for_score(policy, score):
    """Map an integer score (0-100) to its band under ``policy``.

    Band edges are inclusive at the low cutoff and exclusive at the high
    cutoff; CRITICAL covers [thresholds["CRITICAL"], 100].
    """
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("score must be an int within 0-100")
    thresholds = policy.thresholds
    for index, band in enumerate(BANDS):
        low = thresholds[band]
        high = thresholds[BANDS[index + 1]] if index + 1 < len(BANDS) else 101
        if low <= score < high:
            return band
    raise ValueError("policy thresholds do not cover the score")  # pragma: no cover - validation prevents this


def _validate_alert(alert):
    if not isinstance(alert, dict):
        raise ValueError("alert must be a mapping")
    for key in ("id", "rule", "severity", "subject", "reason", "recommended_action"):
        if not isinstance(alert.get(key), str) or not alert[key]:
            raise ValueError(f"alert field must be a non-empty string: {key}")
    if alert["rule"] not in RULE_FACTORS:
        raise ValueError("Unsupported rule")
    if alert["severity"] not in BANDS:
        raise ValueError("alert severity must be one of: " + ", ".join(BANDS))
    event_ids = alert.get("event_ids")
    if not isinstance(event_ids, list) or any(not isinstance(i, str) or not i for i in event_ids):
        raise ValueError("alert event_ids must be a list of non-empty strings")
    return alert


def _validate_event(event):
    if not isinstance(event, dict):
        raise ValueError("event must be a mapping")
    for key in ("id", "institution", "kind", "subject", "timestamp"):
        if not isinstance(event.get(key), str) or not event[key]:
            raise ValueError(f"event field must be a non-empty string: {key}")
    if event["kind"] not in EVENT_KINDS:
        raise ValueError("Unrecognised event kind")
    amount = event.get("amount_minor")
    if type(amount) is not int or amount < 0:
        raise ValueError("event amount_minor must be a non-negative int")
    try:
        datetime.fromisoformat(event["timestamp"])
    except ValueError:
        raise ValueError("event timestamp must be ISO-8601") from None
    return event


def _evidence_index(events):
    by_id = {}
    for event in events:
        _validate_event(event)
        existing = by_id.get(event["id"])
        if existing is not None and existing != event:
            raise ValueError("Conflicting event identifier")
        if existing is None:
            by_id[event["id"]] = event
    return by_id


def _resolve_evidence(alert, by_id):
    """Return (resolvable evidence in alert order, missing event ids)."""
    evidence = [by_id[event_id] for event_id in alert["event_ids"] if event_id in by_id]
    missing = [event_id for event_id in alert["event_ids"] if event_id not in by_id]
    return evidence, missing


def _weight_for(policy, factor):
    try:
        weight = policy.factor_weights[factor]
    except (KeyError, AttributeError, TypeError):
        raise ValueError(f"Policy lacks a weight for factor: {factor}") from None
    if isinstance(weight, bool) or not isinstance(weight, (int, float)) or weight < 0:
        raise ValueError(f"Policy weight for factor must be a non-negative number: {factor}")
    return weight


def _fmt(value):
    """Deterministic float formatting for explanation text."""
    text = f"{value:.2f}".rstrip("0").rstrip(".")
    return text if text else "0"


def _factor_failure_count(evidence, missing, alert):
    failures = [e for e in evidence if e["kind"] == "login_failed"]
    raw = min(len(failures) / FAILURE_COUNT_DIVISOR, 1.0)
    rationale = (f"{len(failures)} failed login events in evidence; "
                 f"normalised min(count/{FAILURE_COUNT_DIVISOR}, 1) = {_fmt(raw)}.")
    return raw, [e["id"] for e in failures], rationale


def _factor_failure_to_success_proximity(evidence, missing, alert):
    window = timedelta(minutes=PROXIMITY_WINDOW_MINUTES)
    failures = [e for e in evidence if e["kind"] == "login_failed"]
    successes = [e for e in evidence if e["kind"] == "login_success"]
    used = []
    if failures and successes:
        failure_times = [datetime.fromisoformat(e["timestamp"]) for e in failures]
        success_times = [datetime.fromisoformat(e["timestamp"]) for e in successes]
        if any(timedelta(0) <= (success - failure) <= window
               for success in success_times for failure in failure_times):
            raw = 1.0
            used = failures + successes
            rationale = (f"A successful login follows failed attempts within "
                         f"{PROXIMITY_WINDOW_MINUTES} minutes; raw value 1.0.")
        else:
            raw = 0.0
            used = failures + successes
            rationale = (f"No successful login follows a failed attempt within "
                         f"{PROXIMITY_WINDOW_MINUTES} minutes; raw value 0.0.")
    else:
        raw = 0.0
        rationale = "Evidence contains no failed-attempt/success pair; raw value 0.0."
    return raw, [e["id"] for e in used], rationale


def _factor_institution_fanout(evidence, missing, alert):
    institutions = {e["institution"] for e in evidence}
    raw = min((len(institutions) - 1) / FANOUT_DIVISOR, 1.0) if institutions else 0.0
    rationale = (f"{len(institutions)} distinct institutions in evidence; "
                 f"normalised min((count-1)/{FANOUT_DIVISOR}, 1) = {_fmt(raw)}.")
    return raw, [e["id"] for e in evidence], rationale


def _factor_amount_exposure(evidence, missing, alert):
    total = sum(e["amount_minor"] for e in evidence)
    raw = min(total / AMOUNT_EXPOSURE_CAP_MINOR, 1.0)
    used = [e["id"] for e in evidence if e["amount_minor"] > 0]
    rationale = (f"Gross minor-unit value in evidence is {total} (normalised "
                 f"min(total/{AMOUNT_EXPOSURE_CAP_MINOR}, 1) = {_fmt(raw)}).")
    return raw, used, rationale


def _factor_beneficiary_ambiguity(evidence, missing, alert):
    raw = 1.0 if evidence else 0.0
    rationale = ("Constant honesty factor (LAB-1): a shared synthetic beneficiary alone is "
                 f"ambiguous; raw value {_fmt(raw)} at a deliberately low weight.")
    return raw, [e["id"] for e in evidence], rationale


def _factor_mismatch_presence(evidence, missing, alert):
    mismatches = [e for e in evidence if e["kind"] == "ledger_mismatch"]
    raw = 1.0 if mismatches else 0.0
    rationale = (f"{len(mismatches)} reconciliation mismatch events in evidence; "
                 f"raw value {_fmt(raw)}.")
    return raw, [e["id"] for e in mismatches], rationale


def _factor_evidence_completeness(evidence, missing, alert):
    referenced = len(alert["event_ids"])
    if referenced == 0:
        return 0.0, [], "Alert references no event identifiers; raw value 0.0."
    raw = len(evidence) / referenced
    rationale = (f"{len(evidence)} of {referenced} referenced event identifiers resolved; "
                 f"raw value {len(evidence)}/{referenced} = {_fmt(raw)}.")
    return raw, [e["id"] for e in evidence], rationale


_FACTORS = {
    "failure_count": _factor_failure_count,
    "failure_to_success_proximity": _factor_failure_to_success_proximity,
    "institution_fanout": _factor_institution_fanout,
    "amount_exposure": _factor_amount_exposure,
    "beneficiary_ambiguity": _factor_beneficiary_ambiguity,
    "mismatch_presence": _factor_mismatch_presence,
    "evidence_completeness": _factor_evidence_completeness,
}


def _build_explanation(alert, policy_version, score, band, factors, recommendation):
    contributions = "; ".join(
        f"{factor.name} contributes {_fmt(factor.contribution)} "
        f"(raw {_fmt(factor.raw_value)} x weight {_fmt(factor.weight)})"
        for factor in factors)
    roles = ", ".join(recommendation.required_review_roles)
    return (
        f"Alert {alert['id']} (rule {alert['rule']}, subject {alert['subject']}) scored "
        f"{score}/100 ({band}) under policy {policy_version}. "
        f"{contributions}. "
        f"Recommendation {recommendation.code} requires human review by {roles}; "
        f"no action was executed."
    )


def assess(alert, events, policy):
    """Assess one alert against a policy version.

    Args:
        alert: plain dict per the detection contract (id, rule, severity,
            subject, institutions, event_ids, reason, recommended_action,
            status). Unknown rules raise ValueError (mirroring the existing
            LAB-1 triage behaviour).
        events: list of plain event dicts (id, institution, timestamp, kind,
            subject, amount_minor). Duplicate ids with conflicting content
            raise ValueError; the alert's event_ids are resolved against this
            list and unresolvable ids reduce the evidence_completeness factor
            and raise a REVIEW_LIMITED limitation.
        policy: a PolicyVersion (or any object with thresholds,
            factor_weights, recommendations, version).

    Returns:
        RiskAssessment with score = clamp(round(sum(contributions)), 0, 100)
        and band mapping per the module docstring. Deterministic: identical
        inputs give identical output. Review-only: the recommendation always
        requires human review and never executes an action.
    """
    _validate_alert(alert)
    by_id = _evidence_index(events)
    rule = alert["rule"]
    evidence, missing = _resolve_evidence(alert, by_id)

    factors = []
    for name in RULE_FACTORS[rule]:
        weight = _weight_for(policy, name)
        raw, evidence_ids, rationale = _FACTORS[name](evidence, missing, alert)
        factors.append(FactorAssessment(
            name=name,
            description=FACTOR_DESCRIPTIONS[name],
            raw_value=raw,
            weight=weight,
            contribution=weight * raw,
            evidence_ids=tuple(sorted(set(evidence_ids))),
            rationale=rationale,
        ))

    total = 0.0
    for factor in factors:
        total += factor.contribution
    score = min(100, max(0, round(total)))
    band = band_for_score(policy, score)

    try:
        band_recommendation = policy.recommendations[band]
    except (KeyError, AttributeError, TypeError):
        raise ValueError(f"Policy lacks a recommendation for band: {band}") from None

    recommendation = Recommendation(
        code=band_recommendation.code,
        required_review_roles=tuple(band_recommendation.required_review_roles),
        human_review_required=True,
        action_executed=False,
        notes=(f"{band_recommendation.notes} "
               f"Rule guidance from the alert: {alert['recommended_action']}."),
    )

    limitations = list(BASE_LIMITATIONS) + [RULE_LIMITATIONS[rule]]
    if missing:
        limitations.append(
            f"{REVIEW_LIMITED_FLAG}: {len(missing)} of {len(alert['event_ids'])} referenced "
            f"evidence events could not be resolved ({', '.join(missing)}); "
            f"factor contributions were reduced accordingly."
        )

    explanation = _build_explanation(alert, policy.version, score, band, factors, recommendation)

    return RiskAssessment(
        policy_version=policy.version,
        alert_id=alert["id"],
        subject=alert["subject"],
        rule=rule,
        score=score,
        band=band,
        factors=tuple(factors),
        explanation=explanation,
        recommendation=recommendation,
        limitations=tuple(limitations),
    )
