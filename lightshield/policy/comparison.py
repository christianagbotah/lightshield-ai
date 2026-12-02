"""Policy comparison and rollback simulation (PROPOSED, simulation-only).

Workstream Z03 (issue #3). These helpers re-assess the same alerts under two
policy versions and report what would change. They are review aids only:

- ``compare_policies`` shows per-alert score/band/recommendation differences
  and aggregate band migration counts (e.g. MEDIUM->HIGH).
- ``simulate_rollback`` re-assesses identical inputs under a previous policy
  version and labels the result explicitly as a simulation: no stored
  decision, case or policy state is altered.

Both functions are pure: they never mutate their inputs (covered by tests)
and produce deterministic output.
"""
from .policies import PolicyVersion, default_registry
from .scoring import assess

__all__ = ["compare_policies", "simulate_rollback"]

_SIMULATION_NOTE = "simulation only: no stored decision, case or policy state is altered"

_COMPARISON_LIMITATIONS = (
    "Comparison is computed on the supplied synthetic alerts only; it is not a forecast of real-world impact.",
    _SIMULATION_NOTE,
)


def _resolve(policy, registry):
    """Accept a PolicyVersion instance or a version id (looked up in the registry)."""
    if isinstance(policy, PolicyVersion):
        return policy
    if isinstance(policy, str):
        return registry.get(policy)
    raise ValueError("Policy must be a PolicyVersion or a version id string")


def _assess_all(alerts, events, policy):
    return [assess(alert, events, policy) for alert in alerts]


def compare_policies(policy_a, policy_b, alerts, events, registry=None):
    """Compare two policy versions over the same alerts and events.

    Args:
        policy_a / policy_b: PolicyVersion objects or version id strings
            (resolved against ``registry``, defaulting to the shipped registry).
        alerts: list of plain alert dicts.
        events: list of plain event dicts shared by all alerts.

    Returns:
        A deterministic report dict:
        ``{"policy_a", "policy_b", "alerts": [per-alert diff...], "summary": {...},
           "limitations": [...]}`` where each per-alert diff is
        ``{"alert_id", "rule", "score_a", "score_b", "band_a", "band_b",
           "recommendation_a", "recommendation_b", "changed", "delta"}`` with
        ``delta = score_b - score_a``. The summary aggregates band migrations
        (``"BAND_X->BAND_Y"`` counts), changed alert count, recommendation
        code changes and total/mean score deltas.

    Pure function: inputs are never mutated.
    """
    reg = registry if registry is not None else default_registry()
    a = _resolve(policy_a, reg)
    b = _resolve(policy_b, reg)
    if not isinstance(alerts, list):
        raise ValueError("alerts must be a list of alert dicts")
    if not isinstance(events, list):
        raise ValueError("events must be a list of event dicts")

    assessments_a = _assess_all(alerts, events, a)
    assessments_b = _assess_all(alerts, events, b)

    entries = []
    migrations = {}
    changed = 0
    recommendation_changes = 0
    delta_total = 0
    for first, second in zip(assessments_a, assessments_b):
        delta = second.score - first.score
        entry = {
            "alert_id": first.alert_id,
            "rule": first.rule,
            "score_a": first.score,
            "score_b": second.score,
            "band_a": first.band,
            "band_b": second.band,
            "recommendation_a": first.recommendation.code,
            "recommendation_b": second.recommendation.code,
            "changed": (delta != 0 or first.band != second.band
                        or first.recommendation.code != second.recommendation.code),
            "delta": delta,
        }
        entries.append(entry)
        if entry["changed"]:
            changed += 1
        if first.band != second.band:
            key = f"{first.band}->{second.band}"
            migrations[key] = migrations.get(key, 0) + 1
        if first.recommendation.code != second.recommendation.code:
            recommendation_changes += 1
        delta_total += delta

    return {
        "policy_a": a.version,
        "policy_b": b.version,
        "alerts": entries,
        "summary": {
            "alerts_compared": len(entries),
            "alerts_changed": changed,
            "band_migrations": {key: migrations[key] for key in sorted(migrations)},
            "recommendation_code_changes": recommendation_changes,
            "score_delta_total": delta_total,
            "score_delta_mean": round(delta_total / len(entries), 4) if entries else None,
        },
        "limitations": list(_COMPARISON_LIMITATIONS),
    }


def simulate_rollback(current_version, previous_version, alerts, events, registry=None):
    """Simulate rolling the current policy back to a previous version.

    Re-assesses the identical alerts and events under ``previous_version`` and
    diffs the result against ``current_version``. Explicitly labelled
    "simulation only: no stored decision, case or policy state is altered":
    the function is pure, keeps everything in memory and touches no store,
    case or registry state.

    Args:
        current_version / previous_version: PolicyVersion objects or version
            id strings; the two versions must differ.
        alerts / events: identical inputs to re-assess.
        registry: optional registry used to resolve version id strings.

    Returns:
        A deterministic report dict with the previous-policy assessments,
        the rollback diff (delta = previous - current per alert) and the
        simulation-only note.
    """
    reg = registry if registry is not None else default_registry()
    current = _resolve(current_version, reg)
    previous = _resolve(previous_version, reg)
    if current.version == previous.version:
        raise ValueError("Rollback simulation requires two distinct policy versions")
    if not isinstance(alerts, list):
        raise ValueError("alerts must be a list of alert dicts")
    if not isinstance(events, list):
        raise ValueError("events must be a list of event dicts")

    reassessed = _assess_all(alerts, events, previous)
    comparison = compare_policies(current, previous, alerts, events, registry=reg)

    rollback_diffs = []
    for entry in comparison["alerts"]:
        rollback_diffs.append({
            "alert_id": entry["alert_id"],
            "rule": entry["rule"],
            "score_current": entry["score_a"],
            "score_previous": entry["score_b"],
            "band_current": entry["band_a"],
            "band_previous": entry["band_b"],
            "recommendation_current": entry["recommendation_a"],
            "recommendation_previous": entry["recommendation_b"],
            "changed": entry["changed"],
            # Rollback direction: entry["delta"] is score_b - score_a with
            # a=current and b=previous, i.e. already previous - current.
            "delta": entry["delta"],
        })

    return {
        "simulation": "POLICY_ROLLBACK",
        "simulation_only": True,
        "note": _SIMULATION_NOTE,
        "current_version": current.version,
        "previous_version": previous.version,
        "reassessed_under": previous.version,
        "rollback_diffs": rollback_diffs,
        "assessments_previous_policy": [assessment.to_dict() for assessment in reassessed],
        "comparison": comparison,
        "limitations": list(_COMPARISON_LIMITATIONS),
    }
