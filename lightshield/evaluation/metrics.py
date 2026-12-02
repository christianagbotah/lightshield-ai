"""Pure metric functions for the Z02 detection evaluation framework.

Every ratio is computed with an explicit zero-denominator policy: when a
denominator is zero the metric is ``None`` rather than a division by zero.
Nothing in this module touches the corpus, the filesystem or the detection
engine, so the mathematics can be unit-tested with hand-computed cases.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Sequence, Tuple

#: Detection rules under evaluation (mirrors lightshield.core.analyze).
RULES: Tuple[str, ...] = ("AUTH_ANOMALY", "CROSS_INSTITUTION", "LEDGER_INTEGRITY")

#: Confusion-matrix cell names.
CELLS: Tuple[str, ...] = ("tp", "fp", "fn", "tn")

Matrix = Dict[str, int]


def safe_div(numerator: float, denominator: float) -> Optional[float]:
    """Divide, returning None when the denominator is zero (never raise)."""
    if denominator == 0:
        return None
    return numerator / denominator


def rule_metrics(tp: int, fp: int, fn: int, tn: int) -> Dict[str, Optional[float]]:
    """Precision/recall/F1/FPR/FNR plus raw counts for one confusion matrix.

    Formulas (see docs/EVALUATION.md):

    - precision = tp / (tp + fp)
    - recall    = tp / (tp + fn)
    - f1        = 2 * precision * recall / (precision + recall)
    - fpr       = fp / (fp + tn)
    - fnr       = fn / (fn + tp)

    Zero denominators yield ``None``.  When precision and recall are both
    defined and both zero (no true positives, at least one error) F1 is 0.0
    by the standard convention.
    """
    precision = safe_div(tp, tp + fp)
    recall = safe_div(tp, tp + fn)
    if precision is None or recall is None:
        f1: Optional[float] = None
    elif precision + recall == 0:
        f1 = 0.0
    else:
        f1 = 2 * precision * recall / (precision + recall)
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "fpr": safe_div(fp, fp + tn),
        "fnr": safe_div(fn, fn + tp),
    }


def classify_cell(expected: Iterable[str], observed: Iterable[str], rule: str) -> str:
    """Classify one (scenario, rule) cell as 'tp', 'fp', 'fn' or 'tn'.

    ``expected`` is the authored ground-truth rule set for the scenario and
    ``observed`` is the rule set actually produced by ``analyze()``.
    """
    exp, obs = rule in expected, rule in observed
    if exp and obs:
        return "tp"
    if obs and not exp:
        return "fp"
    if exp and not obs:
        return "fn"
    return "tn"


def rule_matrix(pairs: Sequence[Tuple[Iterable[str], Iterable[str]]], rule: str) -> Matrix:
    """Confusion matrix for one rule across (expected, observed) scenario pairs."""
    matrix: Matrix = {cell: 0 for cell in CELLS}
    for expected, observed in pairs:
        matrix[classify_cell(expected, observed, rule)] += 1
    return matrix


def pooled_counts(pairs: Sequence[Tuple[Iterable[str], Iterable[str]]],
                  rules: Sequence[str] = RULES) -> Matrix:
    """Micro/pooled counts: the sum of every per-rule confusion matrix."""
    totals: Matrix = {cell: 0 for cell in CELLS}
    for rule in rules:
        for cell, value in rule_matrix(pairs, rule).items():
            totals[cell] += value
    return totals


def macro_f1(per_rule: Dict[str, Dict[str, Optional[float]]]) -> Optional[float]:
    """Unweighted mean of per-rule F1 scores over rules with a defined F1.

    Rules whose F1 is ``None`` (undefined denominator) are skipped; if no rule
    has a defined F1 the macro average is ``None``.
    """
    values = [m["f1"] for m in per_rule.values() if m["f1"] is not None]
    if not values:
        return None
    return sum(values) / len(values)


def summarize(pairs: Sequence[Tuple[Iterable[str], Iterable[str]]],
              rules: Sequence[str] = RULES) -> Dict[str, object]:
    """Build a full metrics section from (expected, observed) scenario pairs.

    Returns the pooled counts and ratios, the macro-F1 across rules and the
    complete per-rule confusion matrices with per-rule metrics.
    """
    per_rule = {rule: rule_metrics(**rule_matrix(pairs, rule)) for rule in rules}
    pooled = rule_metrics(**pooled_counts(pairs, rules))
    section: Dict[str, object] = {"scenario_count": len(pairs)}
    section.update(pooled)
    section["macro_f1"] = macro_f1(per_rule)
    section["per_rule"] = per_rule
    return section


def empty_matrix() -> Matrix:
    """A fresh all-zero confusion matrix."""
    return {cell: 0 for cell in CELLS}


def matrix_from_outcomes(outcomes: Iterable[Dict[str, object]],
                         rules: Sequence[str] = RULES) -> Matrix:
    """Rebuild pooled counts from runner outcome dicts (independent check)."""
    totals = empty_matrix()
    for outcome in outcomes:
        for rule in rules:
            totals[outcome["classification"][rule]] += 1  # type: ignore[index]
    return totals
