# Worklog — workstream Z02: detection evaluation framework

Author: Z.ai parallel agent — workstream Z02 (issue #3)
Branch: `zai/evaluation` (from main `a9b9cf2`). Date: 2026-12-02.

## Task summary

Implement an independently authored, comprehensive synthetic
financial-cybersecurity detection evaluation framework for
`lightshield.core.analyze`, as a new stdlib-only package
`lightshield/evaluation/` plus tests and docs. Labels are authored from
written threat definitions (docs/EVALUATION.md) with full provenance;
divergences between authored labels and observed behavior are reported
honestly, never hidden, and `lightshield/core.py` was never modified.

## Files added (nothing else in the repo was touched)

- `lightshield/evaluation/__init__.py` — public API.
- `lightshield/evaluation/engine.py` — corpus loader + strict validator
  (mirrors core event validation; identical-content duplicate ids legal,
  conflicting content rejected; committed-corpus coverage policy).
- `lightshield/evaluation/corpus.json` — 59 hand-authored scenarios,
  212 event rows, nine categories, per-scenario provenance
  (author/created/rationale), 41 dev / 18 holdout.
- `lightshield/evaluation/metrics.py` — pure metric functions;
  zero denominators yield `None`, never division by zero.
- `lightshield/evaluation/runner.py` — `run_evaluation()`: per-scenario
  observed-vs-expected classification, overall/dev/holdout sections with
  pooled and per-rule confusion matrices, honest `discrepancies` list with
  full provenance, latency section with explicit caveat, limitations,
  determinism (latency excluded).
- `lightshield/evaluation/__main__.py` — `python3 -m lightshield.evaluation`.
- `tests/test_evaluation.py` — 53 tests incl. pinned regression baseline.
- `docs/EVALUATION.md` — methodology: threat definitions, labeling standard
  and provenance model, split policy, metric formulas, latency methodology,
  baseline, honest limitations, relationship to `lightshield/evaluate.py`.
- `lightshield/evaluation/WORKLOG.md` — this log.

## Commits (this branch, main..HEAD at time of writing)

- `fa29583` Add Z02 detection evaluation framework package and corpus
- `e5213e7` Add comprehensive test suite for the Z02 evaluation framework
- (final commit, this file) Add evaluation methodology docs and Z02 worklog

## Corpus statistics (committed)

- 59 scenarios / 212 event rows; categories: legitimate 10, auth_anomaly 8,
  ledger 5, cross_institution 5, ambiguous_beneficiary 6, duplicate_event 5,
  delayed_out_of_order 5, time_boundary 9, composite 6.
- Split: 41 dev / 18 holdout (69.5% / 30.5%), mixed across all categories.

## Measured results (honest, as measured — synthetic only)

- Overall (177 cells = 59 × 3 rules): tp 40, fp 5, fn 0, tn 132;
  precision 40/45 ≈ 0.8889, recall 1.0, F1 80/85 ≈ 0.9412,
  FPR 5/137 ≈ 0.0365, FNR 0.0, macro-F1 ≈ 0.9495. Total alerts: 49.
- Per rule (tp/fp/fn/tn): AUTH_ANOMALY 17/0/0/42,
  CROSS_INSTITUTION 14/5/0/40, LEDGER_INTEGRITY 9/0/0/50.
- Dev: 28/3/0/92. Holdout: 12/2/0/40 (reported as measured, never tuned).
- **Discrepancies: exactly 5, all honest false positives of the
  ambiguous-beneficiary labeling standard** (CROSS_INSTITUTION cannot
  observe benign intent): EVAL-0029, EVAL-0030, EVAL-0031, EVAL-0034
  (ambiguous_beneficiary) and EVAL-0059 (composite: benign payroll sweep
  alongside a genuine auth anomaly). No missed detections, no unexpected
  divergences. No labels were changed after authoring: every divergence was
  analyzed and confirmed to be the designed false-positive source, not an
  authoring error. One authoring-tooling fix happened before commit: the
  boundary scenarios EVAL-0045/0046/0047 timestamps were corrected during
  authoring (initial drafts did not place the decisive failure exactly on
  the 10:00 boundary); final labels and timestamps were verified against the
  definitions above before the corpus was committed.

## Actual verification outputs (repo root, 2026-12-02)

1. `python3 -m unittest discover -s tests -v` (existing 57 + new 53):

   ```
   ----------------------------------------------------------------------
   Ran 110 tests in 1.555s

   OK
   ```

2. `python3 -m lightshield.demo`:

   ```
   9 events; 3 alerts; chain verified: True
   ```

3. `python3 -m lightshield.lab`:

   ```
   {
     "mode": "SYNTHETIC_ONLY",
     "events": 9,
     "cases": [ ... 3 REVIEWED cases ... ],
     "audit_records": 25,
     "export_verified_in_process": true,
     "audit_head": "18010256fcc7d84f3d612d826e55be383a96006526d42c2cee76da6ae09b92f9",
     "limitation": "Ephemeral demonstration keys; export verification only in this process. No independent anchor."
   }
   ```

4. `python3 -m lightshield.evaluation` — valid JSON report on stdout
   (sections: framework, corpus, overall, dev, holdout, outcomes,
   discrepancies, latency, limitations); also writes the gitignored
   `build/evaluation-corpus.json`. Key figures:

   ```
   overall: tp=40 fp=5 fn=0 tn=132 precision=0.8889 recall=1.00 f1=0.9412 fpr=0.0365 fnr=0.00 macro_f1=0.9495
   dev: 41 scenarios; holdout: 18 scenarios
   discrepancies: ['EVAL-0029', 'EVAL-0030', 'EVAL-0031', 'EVAL-0034', 'EVAL-0059']
   ```

5. `git log --oneline main..HEAD`, `git status --porcelain` (clean apart
   from the new files of each commit; ignored `build/` outputs never
   committed), `git diff --name-status main...HEAD` shows additions only.

## Known limitations

- Synthetic, hand-authored, small corpus (59 scenarios); labels carry
  author-intent provenance, not independent ground truth — an independent
  label review is recommended before any operational claim.
- The deliberate false positives are authored by the same agent that wrote
  the threat definitions (self-authored FP source).
- Latency is in-process, interpreter-dominated and non-representative.
- Metrics describe the synthetic demo detector only; they must never be
  presented as real banking detection performance.
- Not covered: adversarial evasion inputs, ingestion/store layers,
  concurrency, large-scale load.

## Integration requirements / notes for the lead agent

1. **No existing file was modified.** `lightshield/evaluate.py` is untouched;
   the new package is `lightshield/evaluation/` (distinct module path).
   Consolidating the two evaluations is a lead decision; the existing
   9-scenario smoke evaluation can remain as-is or delegate to the new
   framework.
2. **The pinned baseline in `tests/test_evaluation.py` is a tripwire.**
   Any change to `lightshield/core.py` detection semantics or to
   `corpus.json` will break `TestPinnedBaseline` by design; such a change
   must update the pins in a reviewed commit that states the intent.
3. `run_evaluation(scenarios=...)` accepts validated mini-corpora
   (per-scenario validation only; the 45–60/all-categories policy applies
   only to the committed fixture).
4. Corpus regeneration: `corpus.json` is committed data — edit it directly
   (JSON array; keep `expected_rules` sorted, event ids namespaced
   `DEMO-EVAL-NNNN-k`). The loader's `CorpusError` messages pinpoint the
   offending scenario when validation fails.
5. The CLI writes `build/evaluation-corpus.json` (gitignored); if a CI job
   wants the artifact, upload `build/` as the existing workflow does.
6. Recommended follow-ups: independent label review, adversarial-evasion
   category, and a consolidation decision for `evaluate.py`.

## Delivery record (Z.ai parallel agent, 2026-12-02)

- Pull request: https://github.com/christianagbotah/lightshield-ai/pull/7 (Z02 evaluation framework)
- Branch head at PR creation: `1250e59`
- Push credentials: a GitHub personal access token was supplied out-of-band by the repository owner for git push access. It is intentionally **not** recorded in this repository or any committed file — secrets must never be committed (see docs/SECURITY.md). The owner should rotate the token when the engagement ends.
- These workstream branches are additive-only; the lead (ChatGPT) retains review, integration and release ownership. Do not merge without independent review.
