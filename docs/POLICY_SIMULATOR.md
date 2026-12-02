# Financial risk policy simulator (PROPOSED)

Workstream Z03 (issue #3) — Lightworld Technologies Ltd. This module is a
**standalone, versioned, review-only** policy simulation package:
`lightshield/policy/`. It is stdlib-only and **simulation-only**: it computes
illustrative risk scores for synthetic alerts, simulates review/appeal
workflows and compares policy revisions. It never executes a financial action,
holds an account, intercepts a transaction or persists anything beyond
in-memory objects (the demo CLI writes a JSON report under the gitignored
`build/` directory).

Every recommendation produced anywhere in the module carries
`human_review_required: true` and `action_executed: false`.

Status: **PROPOSED contracts pending an agreed integration contract with the
lead.** Nothing here is production-ready or validated against real data.

## Running it

```sh
python3 -m unittest discover -s tests -v      # includes tests/test_policy.py
python3 -m lightshield.policy                 # prints the JSON simulation report
python3 -m lightshield.policy --no-write      # skip writing build/policy-simulation.json
```

The report is deterministic (no clocks, no randomness): identical runs produce
byte-identical output.

## Package layout

| File | Purpose |
|---|---|
| `policies.py` | Immutable `PolicyVersion` records, `PolicyRegistry`, shipped POL-LAB-1/POL-LAB-2 |
| `scoring.py` | `assess(alert, events, policy)` and the documented formula |
| `workflow.py` | PROPOSED review/appeal state machine (in-memory only) |
| `feedback.py` | PROPOSED analyst feedback / false-positive / appeal data contracts |
| `comparison.py` | `compare_policies` and `simulate_rollback` |
| `__main__.py` | Demo CLI; the only module allowed to import `lightshield.core` |

Decoupling rule: the public API accepts plain `alert`/`event` dicts and policy
objects. The package imports nothing from `lightshield.cases`, `identity`,
`store`, `portal`, `envelope` or `evaluate`; `lightshield.core` is imported
only by `__main__.py` (to build demo inputs from `analyze(scenario())`).

## Input contracts (plain dicts)

```
alert  = {"id": <16 hex>, "rule": "AUTH_ANOMALY|CROSS_INSTITUTION|LEDGER_INTEGRITY",
          "severity": "HIGH|CRITICAL", "subject": "SYN-...", "institutions": [...],
          "event_ids": [...], "reason": "...", "recommended_action": "...",
          "status": "REVIEW_REQUIRED"}

event  = {"id": "...", "institution": "...", "timestamp": "<ISO-8601 UTC>",
          "kind": "login_failed|login_success|transfer|ledger_mismatch|normal",
          "subject": "SYN-...", "amount_minor": <int>}
```

`assess` validates these shapes and raises `ValueError` on unknown rules
(mirroring the existing LAB-1 triage message), conflicting event identifiers,
unknown event kinds, negative amounts and non-ISO timestamps. The detection
`severity` field is advisory only: the score is computed from evidence factors,
not from the detector's severity label.

## Versioning model

`PolicyVersion` is a frozen dataclass with read-only mapping views:

- `version` — registry id (e.g. `POL-LAB-1`), uppercase pattern.
- `created` — fixed ISO date string (deterministic; no clock is consulted).
- `author`, `summary`, `notes` — provenance.
- `thresholds` — band -> inclusive low cutoff; all four bands
  (LOW/MEDIUM/HIGH/CRITICAL) required, strictly increasing within 0–100,
  `LOW == 0` so every score maps to a band.
- `factor_weights` — factor -> weight; all seven factors required explicitly,
  each in `[0, WEIGHT_CAP=100]` (zero weights allowed and meaningful).
- `recommendations` — band -> `{code, required_review_roles, notes}`; must
  cover all four bands; roles are ANALYST/SUPERVISOR/AUDITOR (mirrored from the
  lab case workflow as string constants, not imports).

`PolicyRegistry` (in-memory): `register` rejects duplicates and invalid shapes,
`get` raises `KeyError` for unknown versions, `list()` keeps registration
order, `latest()` returns the most recently registered version. Registered
versions cannot be mutated: the dataclass is frozen and the mapping fields are
read-only views (assignment raises; mapping mutation raises `TypeError`).

### Shipped versions

| | POL-LAB-1 | POL-LAB-2 |
|---|---|---|
| Purpose | Baseline equivalence revision | Proposed revision (demo only) |
| Thresholds | LOW 0, MEDIUM 25, HIGH 50, CRITICAL 80 | LOW 0, MEDIUM 30, HIGH 55, CRITICAL 75 |
| failure_count | 36 | 45 |
| failure_to_success_proximity | 23 | 30 |
| institution_fanout | 10 | 25 |
| amount_exposure | 10 | 45 |
| beneficiary_ambiguity | 5 | 5 |
| mismatch_presence | 70 | 55 |
| evidence_completeness | 20 | 15 |
| CRITICAL review roles | ANALYST, SUPERVISOR | ANALYST, SUPERVISOR, AUDITOR |

**POL-LAB-1 equivalence contract:** for the standard scenario alerts, its
scores equal the existing `lightshield.investigation.risk_recommendation`
outputs (LEDGER_INTEGRITY 90/CRITICAL, AUTH_ANOMALY 70/HIGH,
CROSS_INSTITUTION 35/MEDIUM) and its band-scoped recommendation codes match
(`URGENT_MANUAL_RECONCILIATION`, `REVIEW_AUTHENTICATION`, `REVIEW_CONTEXT`).
This is enforced by tests that import the existing module (tests may import
it; the package API does not).

**POL-LAB-2** is a demonstrably different revision (heavier amount-exposure
weighting, lower static ledger weight, tightened CRITICAL cutoff at 75). Under
the standard scenario it moves AUTH_ANOMALY HIGH→CRITICAL (70→79),
CROSS_INSTITUTION MEDIUM→HIGH (35→55) and LEDGER_INTEGRITY CRITICAL→HIGH
(90→70). It exists to power comparison and rollback simulations and is not an
approved operating policy.

## Scoring formula

The documented contract (verified exactly by tests):

```
contribution_i = weight_i × raw_value_i        (IEEE-754 double multiplication)
total          = Σ contribution_i               (fixed factor order per rule)
score          = clamp(round(total), 0, 100)
                 round = Python built-in round() to an integer
                         (nearest, ties to even)
                 clamp = min(100, max(0, x))
band           = the unique band B with thresholds[B] ≤ score < thresholds[B']
                 (CRITICAL also covers 100; edges are inclusive at the low
                 cutoff and exclusive at the high cutoff)
```

Every factor's contribution is derivable from its `raw_value` and the policy's
`weight`, and the reported score equals the formula exactly.

### Factor catalogue (raw-value normalisation)

| Factor (rule) | Raw value |
|---|---|
| `failure_count` (AUTH_ANOMALY) | `min(failed_logins / 4, 1)` over the evidence |
| `failure_to_success_proximity` (AUTH_ANOMALY) | `1.0` if a success follows a failure within 10 minutes, else `0.0` |
| `institution_fanout` (CROSS_INSTITUTION) | `min((distinct_institutions − 1) / 2, 1)` |
| `amount_exposure` (CROSS_INSTITUTION, LEDGER_INTEGRITY) | `min(total_minor / 850000, 1)` where total_minor is the gross minor-unit value in the evidence (the transfer sum for transfer-based rules) |
| `beneficiary_ambiguity` (CROSS_INSTITUTION) | constant `1.0` at a deliberately low weight — LAB-1 honesty: a shared beneficiary alone is ambiguous |
| `mismatch_presence` (LEDGER_INTEGRITY) | `1.0` if a `ledger_mismatch` event is in evidence, else `0.0` |
| `evidence_completeness` (all rules) | `resolvable_event_ids / referenced_event_ids` |

Normalisation constants live in `scoring.py`
(`AMOUNT_EXPOSURE_CAP_MINOR = 850_000`, divisors 4 and 2, 10-minute proximity
window). They are synthetic and illustrative; moving them into the policy
record is an open integration question.

### Worked example (POL-LAB-1, standard AUTH_ANOMALY alert)

Evidence: 3 failed logins + 1 successful login (all resolvable).

| Factor | Raw value | Weight | Contribution |
|---|---|---|---|
| failure_count | 3/4 = 0.75 | 36 | 27.0 |
| failure_to_success_proximity | 1.0 | 23 | 23.0 |
| evidence_completeness | 4/4 = 1.0 | 20 | 20.0 |
| **Total** | | | **70.0** |

`round(70.0) = 70`, clamp → **70**, band under POL-LAB-1 thresholds (HIGH ≥
50, CRITICAL ≥ 80) → **HIGH** → recommendation `REVIEW_AUTHENTICATION`
(ANALYST, SUPERVISOR), `human_review_required: true`, `action_executed:
false`.

### Evidence completeness and REVIEW_LIMITED

`assess` resolves `alert["event_ids"]` against the supplied events. Missing
identifiers reduce the `evidence_completeness` raw value (and any factor whose
evidence shrank), and the assessment's `limitations` gains a `REVIEW_LIMITED:`
entry naming the unresolvable identifiers. Assessments never fail because of
missing evidence; they get weaker and flagged.

## Band / threshold configuration

Band cutoffs are inclusive at the low edge and exclusive at the high edge:

```
LOW:      [0,    MEDIUM)
MEDIUM:   [MEDIUM, HIGH)
HIGH:     [HIGH,   CRITICAL)
CRITICAL: [CRITICAL, 100]
```

POL-LAB-1: 0/25/50/80 — so 25 → MEDIUM, 50 → HIGH, 80 → CRITICAL.
POL-LAB-2: 0/30/55/75 — so 30 → MEDIUM, 55 → HIGH, 75 → CRITICAL.

`band_for_score(policy, score)` implements the mapping and is directly tested
at every boundary.

## Review/appeal workflow (PROPOSED)

`workflow.py` is an in-memory simulation. Roles ANALYST/SUPERVISOR are defined
locally as string constants mirroring the lab roles used by
`lightshield.cases`; they must be reconciled with an authoritative identity
source in any future integration.

```
                       begin_review (ANALYST, ESCALATE feedback)
  OPEN ──────────────────────────────────────────────► IN_ANALYST_REVIEW
                                                          │
                        confirm_true_positive (ANALYST)  │ mark_false_positive (ANALYST)
                       ┌────────────────────────────────┘│└───────────────────────┐
                       ▼                                  ▼                        │
        CONFIRMED_TRUE_POSITIVE                  MARKED_FALSE_POSITIVE            │
                       │                                  │  │                    │
 close_with_proposed_ │    resolve_false_positive (SUP.)│  │ file_appeal          │
 actions (SUP. cites  │                                  ▼  │ (ANALYST/SUP.)      │
 an analyst confirm)  │                        RESOLVED_ │  ▼                     │
                       │                        FALSE_   │ APPEALED               │
                       ▼                        POSITIVE │   │ restore_for_review │
        CLOSED_WITH_PROPOSED_ACTIONS [terminal]  [term.] │   │ (SUP. RESTORED)    │
                                                          ▼   ▼                   │
                                              RESTORED_FOR_REVIEW  RESOLVED_FALSE_POSITIVE
                                                 [terminal]        [terminal]
```

| Transition | Method | Roles | Mandatory record |
|---|---|---|---|
| OPEN → IN_ANALYST_REVIEW | `begin_review` | ANALYST | `AnalystFeedback(ESCALATE)` |
| IN_ANALYST_REVIEW → CONFIRMED_TRUE_POSITIVE | `confirm_true_positive` | ANALYST | `AnalystFeedback(CONFIRM_TRUE_POSITIVE)` |
| IN_ANALYST_REVIEW → MARKED_FALSE_POSITIVE | `mark_false_positive` | ANALYST | `AnalystFeedback(MARK_FALSE_POSITIVE)` |
| MARKED_FALSE_POSITIVE → APPEALED | `file_appeal` | ANALYST, SUPERVISOR | `AppealRecord(PENDING)` |
| MARKED_FALSE_POSITIVE → RESOLVED_FALSE_POSITIVE | `resolve_false_positive` | SUPERVISOR | `FalsePositiveResolution` |
| APPEALED → RESTORED_FOR_REVIEW | `restore_for_review` | SUPERVISOR | `AppealRecord(RESTORED)` |
| APPEALED → RESOLVED_FALSE_POSITIVE | `reject_appeal` | SUPERVISOR | `AppealRecord(UPHELD_FALSE_POSITIVE)` |
| CONFIRMED_TRUE_POSITIVE → CLOSED_WITH_PROPOSED_ACTIONS | `close_with_proposed_actions` | SUPERVISOR | cited `AnalystFeedback(CONFIRM_TRUE_POSITIVE)` |

Guarantees (all test-enforced):

- No terminal re-entry; every illegal (state, method) pair raises
  `IllegalTransitionError` (a `ValueError`).
- Role enforcement: an analyst cannot close; a supervisor cannot perform
  analyst steps (so a true positive requires an analyst before any closure);
  AUDITOR is not a workflow role. Violations raise `WorkflowRoleError`
  (a `PermissionError`).
- Mandatory feedback records: every transition requires its record kind with
  the right decision/outcome, authored by the acting operator and referencing
  the assessment. A supervisor resolving or closing must cite a record they
  did not author (independent review, mirroring the lab case workflow), and
  an operator cannot appeal their own false-positive marking.
- Deterministic records: ids are SHA-256 digests over
  `(tag, alert_id, sequence, from, to, actor, role, kind, record)`; no clocks.
  Every record carries `proposed_contract: true` and a simulation-only note.
- In-memory only: no persistence, no I/O, no side effects.

## Feedback and appeal contracts (PROPOSED)

Frozen dataclasses in `feedback.py`; all validate on construction (raising
`ValueError` on invalid shapes) and round-trip via `to_dict`/`from_dict`
(strict key sets):

- **AnalystFeedback** — `feedback_id`, `assessment_ref`, `actor_id`
  (`LAB-USER-*` pattern), `role` (ANALYST/SUPERVISOR/AUDITOR), `decision`
  (`CONFIRM_TRUE_POSITIVE|MARK_FALSE_POSITIVE|ESCALATE`), mandatory non-blank
  bounded rationale (1–2000 chars), optional `evidence_refs`.
- **FalsePositiveResolution** — an `AnalystFeedback` with decision
  `MARK_FALSE_POSITIVE`, plus `resolution_basis`
  (`LEGITIMATE_ACTIVITY|EVIDENCE_INSUFFICIENT|BENEFICIARY_EXPLAINED|DETECTION_GAP`)
  and an optional bounded `policy_exception_proposal` (empty = none proposed).
- **AppealRecord** — `appeal_id`, `original_decision`, `appellant`,
  `reviewing_actor`, `outcome` (`PENDING|RESTORED|UPHELD_FALSE_POSITIVE`),
  bounded rationale. The `appeal_id` stays constant across the appeal
  lifecycle; the outcome is amended PENDING → RESTORED/UPHELD.

## Comparison and rollback semantics

- `compare_policies(policy_a, policy_b, alerts, events)` accepts
  `PolicyVersion` objects or version ids (resolved via the default or a
  supplied registry) and returns per-alert diffs
  (`score_a/b`, `band_a/b`, `recommendation_a/b`, `changed`,
  `delta = score_b − score_a`) plus a summary with band migration counts
  (`"MEDIUM->HIGH": 1`, …), changed count, recommendation-code changes and
  total/mean score deltas.
- `simulate_rollback(current, previous, alerts, events)` re-assesses the
  identical inputs under the previous policy and diffs the result. It is
  explicitly labelled `"simulation only: no stored decision, case or policy
  state is altered"`; both functions are pure and covered by tests that
  deep-compare inputs before and after.

Standard scenario, POL-LAB-1 → POL-LAB-2: AUTH 70→79 (HIGH→CRITICAL),
CROSS 35→55 (MEDIUM→HIGH), LEDGER 90→70 (CRITICAL→HIGH); migrations
`{CRITICAL->HIGH: 1, HIGH->CRITICAL: 1, MEDIUM->HIGH: 1}`.

## Integration requirements (for the lead)

1. **Role/identity source:** ANALYST/SUPERVISOR/AUDITOR are mirrored strings.
   An integration must bind them to the authenticated portal identity
   (`lightshield.identity`/`portal`) rather than caller-supplied constants.
2. **Case lifecycle adoption:** the portal/case modules could adopt the
   workflow as follows — `Cases.open` maps to `begin_review`, a new analyst
   decision endpoint maps to `confirm_true_positive`/`mark_false_positive`,
   `Cases.review` maps to the supervisor gates (`resolve_false_positive`,
   appeal outcomes, `close_with_proposed_actions`), and the audit chain
   (`store._audit`) could append the workflow's deterministic record dicts
   (dropping the `proposed_contract` flag once accepted). The existing
   OPEN→REVIEWED→CLOSED lab lifecycle would need extending with the
   false-positive/appeal states.
3. **Persistence:** records are in-memory only. A durable design needs the
   same tenant scoping, audit chaining and encrypted snapshots as cases
   (see docs/EVIDENCE_CUSTODY.md) before storing appeals.
4. **Assessment linkage:** `AnalystFeedback.assessment_ref` currently equals
   the assessment's `alert_id`; a durable contract should reference a stored
   assessment id (policy version + alert) so feedback stays pinned to the
   exact scoring run.
5. **Policy governance:** version approval, author authentication and rollback
   authority are unmodelled; the registry is a proposal artefact, not a
   governed store.

## Limitations

- Synthetic simulation only: illustrative factors, weights and thresholds; no
  real-world validation, calibration or ML modelling.
- Recommendation codes are band-scoped; a rule landing in an unusual band gets
  that band's code (the alert's own `recommended_action` text is preserved in
  the recommendation notes as rule guidance).
- RESTORED_FOR_REVIEW is terminal in this simulation; a production contract
  would restart review (e.g. back to IN_ANALYST_REVIEW) — deliberately out of
  scope for Z03.
- Normalisation constants are module-level, not per-policy.
- No persistence, no concurrency control, no tenant scoping inside the module.
- The module makes no production-readiness claim: no automatic account
  freezing, no transaction interception, no operational financial actions, no
  network calls.
