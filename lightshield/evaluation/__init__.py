"""LightShield detection evaluation framework — workstream Z02.

An independent, honesty-first evaluation of the detection rules implemented
in ``lightshield.core.analyze``, measured against a committed, hand-authored
corpus of labeled synthetic scenarios (``corpus.json``).

Scope and honesty:

- The corpus is synthetic and hand-authored; labels are authored from written
  threat definitions (docs/EVALUATION.md) and carry provenance
  (author/created/rationale per scenario). They are NOT independent ground
  truth and NOT a measure of real banking detection performance.
- False positives and missed detections are reported exactly as measured.
  Divergences between authored labels and observed rule behaviour are listed
  in full in the report's ``discrepancies`` section — never hidden, never
  relabeled to match the implementation.
- ``lightshield/core.py`` is treated as read-only: the evaluation measures
  the detector; it never tunes it.

Relationship to ``lightshield/evaluate.py``: this package is an independent,
far more comprehensive framework (workstream Z02, issue #3). The pre-existing
``evaluate`` module remains untouched; consolidation is a decision for the
lead agent.

Public API::

    from lightshield.evaluation import run_evaluation, load_scenarios, CorpusError
"""
from lightshield.evaluation.engine import (
    CATEGORIES,
    CORPUS_PATH,
    EVENT_FIELDS,
    RULES,
    SPLITS,
    CorpusError,
    load_corpus,
    load_scenarios,
    scenario_events,
    validate_corpus_policy,
    validate_scenario,
    validate_scenarios,
)
from lightshield.evaluation.metrics import (
    RULES as METRIC_RULES,
    classify_cell,
    macro_f1,
    pooled_counts,
    rule_matrix,
    rule_metrics,
    safe_div,
    summarize,
)
from lightshield.evaluation.runner import (
    DEFAULT_REPETITIONS,
    LATENCY_CAVEAT,
    LIMITATIONS,
    run_evaluation,
    run_scenario,
)

__all__ = [
    "CATEGORIES",
    "CORPUS_PATH",
    "DEFAULT_REPETITIONS",
    "EVENT_FIELDS",
    "LATENCY_CAVEAT",
    "LIMITATIONS",
    "METRIC_RULES",
    "RULES",
    "SPLITS",
    "CorpusError",
    "classify_cell",
    "load_corpus",
    "load_scenarios",
    "macro_f1",
    "pooled_counts",
    "rule_matrix",
    "rule_metrics",
    "run_evaluation",
    "run_scenario",
    "safe_div",
    "scenario_events",
    "summarize",
    "validate_corpus_policy",
    "validate_scenario",
    "validate_scenarios",
]
