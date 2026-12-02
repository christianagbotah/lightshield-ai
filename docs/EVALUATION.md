# Detection evaluation framework (workstream Z02)

Scope: synthetic evaluation of the detection rules implemented in
`lightshield.core.analyze` against a committed, hand-authored corpus of
labeled scenarios (`lightshield/evaluation/corpus.json`). This framework
measures the detector; it never tunes it. `lightshield/core.py` is treated as
read-only.

**Honesty statement.** The corpus is synthetic and small. Labels are
hand-authored from written threat definitions and carry author-intent
provenance — they are not independently verified ground truth. Nothing in
this report measures real banking detection performance. False positives and
missed detections are reported exactly as measured, never relabeled to
match the implementation.

## Threat definitions (labeling sources)

Ground-truth labels are authored from these written definitions, **not**
reverse-engineered from the rule code:

1. **AUTH_ANOMALY** — a successful authentication for a subject preceded,
   within the ten minutes ending at that success (boundary inclusive), by
   three or more failed attempts for the same subject. Multiple qualifying
   successes each constitute the threat.
2. **CROSS_INSTITUTION** — the same synthetic beneficiary identifier
   appearing in transfers at two or more distinct institutions within a
   ten-minute window; flagged at most once per subject timeline.
   **Ambiguous-beneficiary exception:** a shared identifier with
   author-declared benign context (salary sweeps, bill-payment and tuition
   patterns; amounts and timing consistent with benign recurring use) is
   labeled as NOT containing the detection pattern. Any rule firing on such
   a scenario is an honest false positive by design.
3. **LEDGER_INTEGRITY** — any reported reconciliation discrepancy
   (`ledger_mismatch` event) must be flagged, one alert per event.

## Labeling standard and provenance model

- Each scenario is a JSON object with: `id` (`EVAL-NNNN`), `name`,
  `category`, `split`, `expected_rules` (the ground-truth label, sorted),
  `author`, `created`, `rationale`, `events`, and optional `notes`.
- The `rationale` is mandatory and states **why** the ground truth is what
  it is, derived from the threat definitions above (label provenance).
- `author` is `Z.ai parallel agent — workstream Z02`; `created` is
  `2026-12-02`. Scenario event ids are namespaced per scenario
  (`DEMO-EVAL-NNNN-k`) and must pass `lightshield.core` validation.
- **Discrepancy policy:** if observed behavior differs from the authored
  label, the label is KEPT and the divergence is surfaced in the report's
  `discrepancies` section with full provenance. A label is corrected only
  when analysis proves an authoring error against the definitions, and the
  correction is recorded in `lightshield/evaluation/WORKLOG.md` and pinned
  test baselines in a reviewed change. The implementation is never modified
  by this framework.
- Identical-content duplicate event ids are legal (mirroring `analyze`
  dedup semantics); one id with conflicting content is invalid.

## Corpus categories

Nine categories, each covering a distinct detection behaviour family
(counts as committed): `legitimate` (10), `auth_anomaly` (8), `ledger` (5),
`cross_institution` (5), `ambiguous_beneficiary` (6, the deliberate
false-positive source), `duplicate_event` (5), `delayed_out_of_order` (5),
`time_boundary` (9), `composite` (6) — **59 scenarios, 212 event rows**.

Boundary pairs worth noting: `EVAL-0045`/`EVAL-0046` (third failure at
exactly 10:00 before success vs 10:01) and `EVAL-0050`/`EVAL-0051`
(cross-institution transfers exactly 10:00 apart vs 10:01); `EVAL-0048` is
the 2-vs-3 failure count boundary; `EVAL-0053` exercises window re-entry
and once-per-subject suppression; `EVAL-0040`/`EVAL-0044` are an
order-independence pair (identical burst, different arrival permutations);
`EVAL-0035`–`0039` carry byte-identical duplicate rows that must not
multiply alerts.

## Split policy

Approximately 70% dev / 30% holdout, assigned explicitly per scenario,
mixed across all nine categories: **41 dev / 18 holdout**. The holdout split
is never used for tuning; its metrics are reported as measured. The
`delayed_out_of_order` scenarios document that detection operates on the
canonical timeline (arrival order and arrival delay do not change
outcomes — `analyze` sorts by `(timestamp, id)`).

## Metrics

Classification granularity is **(scenario × rule)**: each of the three
rules is classified per scenario as tp/fp/fn/tn by comparing the authored
`expected_rules` with the observed rule set. With tp/fp/fn/tn counts:

- precision = tp / (tp + fp)
- recall = tp / (tp + fn)
- F1 = 2 · precision · recall / (precision + recall)
- FPR = fp / (fp + tn)
- FNR = fn / (fn + tp)
- pooled (micro) counts sum every per-rule confusion matrix before ratios;
  macro-F1 is the unweighted mean of per-rule F1.

Zero-denominator policy: any ratio with a zero denominator is reported as
`null` (never a division by zero). When precision and recall are both
defined and both zero, F1 is 0.0 by convention. Macro-F1 averages rules
with a defined F1.

## Latency methodology

Per scenario, `analyze()` is timed in-process with `time.perf_counter`
over at least three repetitions (default five); the report gives the
per-scenario median plus min/mean/median/max over per-scenario medians and
the mean by category. **Caveat (mandatory reading):** this is a tiny
corpus, single-process, interpreter-dominated measurement. It is not
representative of production latency or throughput and must never be cited
as banking-system performance.

## Running and regenerating

```sh
python3 -m unittest discover -s tests -v     # includes the pinned baseline
python3 -m lightshield.evaluation            # prints the full JSON report
```

The CLI also writes `build/evaluation-corpus.json` (gitignored; build
outputs are never committed). Programmatic use:

```python
from lightshield.evaluation import run_evaluation
report = run_evaluation()                    # committed corpus, 5 reps
report = run_evaluation(scenarios=mine, repetitions=3)  # validated mini-corpus
```

Determinism: every report section except `latency` is a pure function of
`corpus.json` and `lightshield.core.analyze`; identical inputs produce
identical reports once the latency section is removed (asserted by tests).

## Committed baseline (2026-12-02) — honest, as measured

- Overall (177 cells = 59 scenarios × 3 rules):
  **tp 40, fp 5, fn 0, tn 132**; precision 40/45 ≈ 0.8889, recall 1.0,
  F1 80/85 ≈ 0.9412, FPR 5/137 ≈ 0.0365, FNR 0.0, macro-F1 ≈ 0.9495.
- Per rule: AUTH_ANOMALY 17/0/0/42, CROSS_INSTITUTION 14/5/0/40,
  LEDGER_INTEGRITY 9/0/0/50 (tp/fp/fn/tn).
- Dev (41 scenarios): tp 28, fp 3, fn 0, tn 92. Holdout (18): tp 12, fp 2,
  fn 0, tn 40 — the holdout false positives are reported, not tuned away.
- Total alerts 49; discrepancies exactly five, **all honest false
  positives** of the ambiguous-beneficiary standard where
  CROSS_INSTITUTION cannot observe benign intent:
  `EVAL-0029`, `EVAL-0030`, `EVAL-0031`, `EVAL-0034` (ambiguous
  beneficiaries) and `EVAL-0059` (benign payroll sweep mixed with a genuine
  auth anomaly). There are no missed detections and no unexpected
  divergences in the committed corpus.
- These numbers are pinned in `tests/test_evaluation.py` as the regression
  tripwire: update them only in a reviewed change that intentionally alters
  the detection rules in `lightshield/core.py` or the committed corpus.

## Limitations

1. Synthetic, hand-authored corpus; labels carry author-intent provenance,
   not independent verification (no real incident ground truth exists).
2. Small corpus (59 scenarios, 212 events) — not a distributional sample;
   rule interaction coverage is broad but shallow.
3. The deliberate false positives are authored by the same agent that
   authored the threat definitions; an independent label review is
   recommended before any operational claim.
4. Latency is in-process and interpreter-dominated; not representative.
5. Measured metrics describe the synthetic demo detector only — they are
   not, and must not be presented as, real banking detection performance.
6. Scenario classes not covered: concurrent ingestion, ingestion-quarantine
   paths, storage/tenant effects (covered elsewhere in the lab suite), and
   adversarial inputs designed to evade the rules.

## Relationship to `lightshield/evaluate.py`

This package is an independent, more comprehensive framework authored under
workstream Z02 (issue #3). The pre-existing `lightshield/evaluate.py`
(9 in-code scenarios with a `legitimate-linked` false-positive case) is
untouched and remains the demo-grade smoke evaluation. Both may be
consolidated later; that is a decision for the lead agent — see
`lightshield/evaluation/WORKLOG.md` for integration requirements.
