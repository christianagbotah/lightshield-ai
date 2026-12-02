"""Evaluation runner: measure ``lightshield.core.analyze`` against the corpus.

For every scenario the runner replays its events through the unmodified
production ``analyze()`` call, records the set of rules that actually fired,
and compares it with the authored ground-truth label.  Divergences are NEVER
hidden: every scenario whose observed rules differ from its authored label is
reported in full (with provenance) in the ``discrepancies`` section.

Report determinism: every section except ``latency`` is a pure function of
``corpus.json`` and ``lightshield.core.analyze``; two runs on identical inputs
produce byte-identical reports once the latency section is removed.
"""
from __future__ import annotations

import statistics
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from lightshield.core import analyze
from lightshield.evaluation import engine, metrics

#: Latency repetitions per scenario (policy: at least three).
MIN_REPETITIONS = 3
DEFAULT_REPETITIONS = 5

LATENCY_CAVEAT = (
    "In-process wall-clock measurement using time.perf_counter around single "
    "analyze() calls on a tiny synthetic corpus. It excludes process startup, "
    "I/O, storage and rendering, is dominated by Python interpreter overhead, "
    "and is NOT representative of production latency or throughput. Never "
    "cite these numbers as real banking-system performance."
)

LIMITATIONS = (
    "Synthetic hand-authored corpus only; labels carry author-intent "
    "provenance (see docs/EVALUATION.md) rather than independent ground "
    "truth. The corpus is small (at most a few dozen scenarios) and is not "
    "sampled from real transaction distributions. Ambiguous-beneficiary "
    "scenarios deliberately produce honest false positives. Latency is "
    "in-process and not representative. Nothing in this report measures real "
    "banking detection performance."
)

DETERMINISM_NOTE = (
    "All sections except 'latency' are deterministic functions of "
    "corpus.json and lightshield.core.analyze; identical inputs yield "
    "identical reports once the latency section is removed."
)


def run_scenario(scenario: Dict[str, Any]) -> Dict[str, Any]:
    """Replay one scenario through ``analyze`` and classify the outcome."""
    events = engine.scenario_events(scenario)
    result = analyze(events)
    alerts = result["alerts"]
    observed = sorted({alert["rule"] for alert in alerts})
    expected = list(scenario["expected_rules"])
    classification = {
        rule: metrics.classify_cell(expected, observed, rule)
        for rule in metrics.RULES
    }
    return {
        "id": scenario["id"],
        "name": scenario["name"],
        "category": scenario["category"],
        "split": scenario["split"],
        "expected": expected,
        "observed": observed,
        "match": observed == expected,
        "alert_count": len(alerts),
        "classification": classification,
        "alerts": [
            {
                "id": alert["id"],
                "rule": alert["rule"],
                "severity": alert["severity"],
                "subject": alert["subject"],
                "event_ids": list(alert["event_ids"]),
            }
            for alert in alerts
        ],
    }


def _measure_latency(scenarios: Sequence[Dict[str, Any]],
                     repetitions: int) -> Dict[str, Any]:
    """Median per-scenario elapsed time of ``analyze`` over repetitions."""
    per_scenario: List[Dict[str, Any]] = []
    medians_ms: List[float] = []
    by_category: Dict[str, List[float]] = {}
    for scenario in scenarios:
        events = engine.scenario_events(scenario)
        samples = []
        for _ in range(repetitions):
            start = time.perf_counter()
            analyze(events)
            samples.append(time.perf_counter() - start)
        median_ms = round(statistics.median(samples) * 1000.0, 6)
        medians_ms.append(median_ms)
        by_category.setdefault(scenario["category"], []).append(median_ms)
        per_scenario.append({
            "id": scenario["id"],
            "category": scenario["category"],
            "events": len(scenario["events"]),
            "median_ms": median_ms,
        })
    mean_by_category = {
        category: round(statistics.mean(values), 6)
        for category, values in sorted(by_category.items())
    }
    return {
        "caveat": LATENCY_CAVEAT,
        "repetitions": repetitions,
        "unit": "milliseconds",
        "per_scenario": per_scenario,
        "min_ms": round(min(medians_ms), 6),
        "mean_ms": round(statistics.mean(medians_ms), 6),
        "median_ms": round(statistics.median(medians_ms), 6),
        "max_ms": round(max(medians_ms), 6),
        "mean_by_category_ms": mean_by_category,
    }


def _discrepancy(scenario: Dict[str, Any], outcome: Dict[str, Any]) -> Dict[str, Any]:
    """Full-provenance record of one observed-vs-expected divergence."""
    expected, observed = outcome["expected"], outcome["observed"]
    fired_not_labeled = sorted(set(observed) - set(expected))
    labeled_not_fired = sorted(set(expected) - set(observed))
    divergence = {}
    for rule in fired_not_labeled:
        divergence[rule] = (
            "false_positive: rule fired although the authored ground-truth "
            "label says no detection was warranted. Keep the label; do not "
            "relabel to match the implementation outside a reviewed change."
        )
    for rule in labeled_not_fired:
        divergence[rule] = (
            "missed_detection: authored threat definition was not detected "
            "by the implementation. Investigate; keep the label unless "
            "analysis proves an authoring error against the definitions."
        )
    entry: Dict[str, Any] = {
        "id": scenario["id"],
        "name": scenario["name"],
        "category": scenario["category"],
        "split": scenario["split"],
        "author": scenario["author"],
        "created": scenario["created"],
        "rationale": scenario["rationale"],
        "expected": expected,
        "observed": observed,
        "divergence": divergence,
    }
    if "notes" in scenario:
        entry["notes"] = scenario["notes"]
    entry["observed_alerts"] = outcome["alerts"]
    return entry


def _section(outcomes: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    pairs: List[Tuple[Sequence[str], Sequence[str]]] = [
        (outcome["expected"], outcome["observed"]) for outcome in outcomes
    ]
    section = metrics.summarize(pairs)
    section["scenario_ids"] = sorted(outcome["id"] for outcome in outcomes)
    return section


def run_evaluation(scenarios: Optional[Sequence[Dict[str, Any]]] = None,
                   repetitions: int = DEFAULT_REPETITIONS
                   ) -> Dict[str, Any]:
    """Run the full evaluation and build the report.

    ``scenarios``: use the committed corpus when None (full corpus policy
    validation applies); otherwise validate the supplied scenario list
    (per-scenario rules only — corpus coverage policy is a fixture policy).
    ``repetitions``: latency repetitions per scenario (>= MIN_REPETITIONS).
    """
    if repetitions < MIN_REPETITIONS:
        raise ValueError(f"latency requires at least {MIN_REPETITIONS} repetitions")
    if scenarios is None:
        scenarios = engine.load_scenarios()
    else:
        scenarios = engine.validate_scenarios(scenarios)

    outcomes = [run_scenario(scenario) for scenario in scenarios]

    categories: Dict[str, int] = {}
    for scenario in scenarios:
        categories[scenario["category"]] = categories.get(scenario["category"], 0) + 1
    splits = {
        split: sum(1 for scenario in scenarios if scenario["split"] == split)
        for split in engine.SPLITS
    }
    event_count = sum(len(scenario["events"]) for scenario in scenarios)

    report: Dict[str, Any] = {
        "framework": {
            "name": "lightshield.evaluation",
            "workstream": "Z02",
            "author": "Z.ai parallel agent — workstream Z02",
            "created": "2026-12-02",
            "detection_target": "lightshield.core.analyze",
            "determinism": DETERMINISM_NOTE,
        },
        "corpus": {
            "source": "lightshield/evaluation/corpus.json",
            "scenario_count": len(scenarios),
            "event_count": event_count,
            "categories": dict(sorted(categories.items())),
            "splits": splits,
            "rules": list(metrics.RULES),
        },
        "overall": _section(outcomes),
        "dev": _section([o for o in outcomes if o["split"] == "dev"]),
        "holdout": _section([o for o in outcomes if o["split"] == "holdout"]),
        "outcomes": [
            {key: outcome[key] for key in (
                "id", "name", "category", "split", "expected", "observed",
                "match", "alert_count", "classification")}
            for outcome in outcomes
        ],
        "discrepancies": [
            _discrepancy(scenario, outcome)
            for scenario, outcome in zip(scenarios, outcomes)
            if not outcome["match"]
        ],
        "latency": _measure_latency(scenarios, repetitions),
        "limitations": LIMITATIONS,
    }
    return report
