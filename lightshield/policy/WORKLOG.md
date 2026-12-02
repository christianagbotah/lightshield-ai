# Worklog — financial risk policy simulator (Workstream Z03)

Task: standalone, versioned, review-only financial risk policy simulation
module for LightShield AI (Lightworld Technologies Ltd.). Branch
`zai/policy-design` off main `a9b9cf2`. This file is an execution log, not a
production claim.

## Task summary

Built `lightshield/policy/` (stdlib-only, no new dependencies) with:

- `policies.py` — immutable `PolicyVersion` records + in-memory
  `PolicyRegistry` (strict shape validation; duplicate/mutation rejection)
  shipping POL-LAB-1 (baseline reproducing the existing LAB-1 triage) and
  POL-LAB-2 (demonstrably different revision).
- `scoring.py` — `assess(alert, events, policy)` with the documented
  contribution formula, per-factor evidence ids and rationales, REVIEW_LIMITED
  handling, unknown-rule ValueError, and review-only recommendations.
- `workflow.py` — PROPOSED in-memory review/appeal state machine with role
  enforcement, mandatory feedback records, independent-review gates and
  deterministic digest-based record ids (all flagged `proposed_contract`).
- `feedback.py` — PROPOSED frozen dataclass contracts (AnalystFeedback,
  FalsePositiveResolution, AppealRecord) with strict validation and
  to_dict/from_dict round-trips.
- `comparison.py` — `compare_policies` (per-alert diffs + band migration
  counts) and `simulate_rollback` (labelled simulation-only; inputs never
  mutated).
- `__main__.py` — `python3 -m lightshield.policy` prints a deterministic
  JSON simulation report (also writes `build/policy-simulation.json`;
  `--no-write` skips it). The only module allowed to import
  `lightshield.core`.
- `tests/test_policy.py` — 92 deterministic test methods.
- `docs/POLICY_SIMULATOR.md` — full design/contract documentation.

Ownership respected: only new files were added (`lightshield/policy/*`,
`tests/test_policy.py`, `docs/POLICY_SIMULATOR.md`, this worklog); no existing
file was modified.

## Commits (main..HEAD)

```
2d7bfe4 Add standalone versioned financial risk policy simulator (Z03)
99b1f3f Document policy simulator design and PROPOSED contracts
(this commit) Record policy simulator worklog and verification outputs
```

## Actual verification outputs (repo root, 2026-12-02)

`python3 -m unittest discover -s tests -v` — final lines:

```
----------------------------------------------------------------------
Ran 149 tests in 1.353s

OK
```

(57 pre-existing + 92 new policy tests; every test method that produces an
assessment asserts `human_review_required=True` and `action_executed=False`.)

`python3 -m lightshield.demo`:

```
9 events; 3 alerts; chain verified: True
```

`python3 -m lightshield.lab` (tail):

```
  "audit_records": 25,
  "export_verified_in_process": true,
  "audit_head": "3015fa947bb94b02bb6d4904284adcc3636b7cc600f6f27b42ba6c8908ef0013",
  "limitation": "Ephemeral demonstration keys; export verification only in this process. No independent anchor."
}
```

`python3 -m lightshield.policy` — exit code 0; stdout parses as JSON with
top-level keys `assessments, comparison, description, input, limitations,
mode, module, policies, rollback_simulation, workflow_traces`; workflow traces
end in `RESTORED_FOR_REVIEW`, `RESOLVED_FALSE_POSITIVE` and
`CLOSED_WITH_PROPOSED_ACTIONS`; the rollback block carries
`"note": "simulation only: no stored decision, case or policy state is
altered"`.

Standard-scenario scores (verified against
`lightshield.investigation.risk_recommendation` in tests):

| Rule | POL-LAB-1 | band | POL-LAB-2 | band |
|---|---|---|---|---|
| AUTH_ANOMALY | 70 | HIGH | 79 | CRITICAL |
| CROSS_INSTITUTION | 35 | MEDIUM | 55 | HIGH |
| LEDGER_INTEGRITY | 90 | CRITICAL | 70 | HIGH |

`git status --porcelain` after the final commit: clean (no build outputs
committed; `build/` is gitignored).

## Known limitations

- Simulation-only, synthetic data; illustrative factors/weights, not a
  validated or calibrated risk model.
- Recommendation codes are band-scoped; the alert's rule guidance is carried
  in the recommendation notes instead.
- `RESTORED_FOR_REVIEW` is terminal in this simulation; a production contract
  would restart review.
- Normalisation constants (amount ceiling 850,000 minor; divisors 4/2;
  10-minute proximity window) are module-level, not per-policy.
- No persistence, concurrency control or tenant scoping inside the module.
- Roles/actor ids are mirrored string patterns (`LAB-USER-*`,
  ANALYST/SUPERVISOR/AUDITOR), not authenticated identities.

## Integration requirements (for the lead agent)

1. Bind ANALYST/SUPERVISOR/AUDITOR to authenticated portal identities before
   any real use; caller-supplied roles are trusted lab constructs only.
2. Portal/case lifecycle adoption path: `Cases.open` ~ `begin_review`; analyst
   decisions ~ `confirm_true_positive`/`mark_false_positive`; supervisor gates
   ~ `resolve_false_positive`/appeal outcomes/`close_with_proposed_actions`;
   workflow record dicts could append to the store audit chain (dropping the
   `proposed_contract` flag once accepted). The OPEN→REVIEWED→CLOSED case
   lifecycle needs new states for false positives and appeals.
3. `AnalystFeedback.assessment_ref` currently equals the assessment's
   `alert_id`; a durable contract should pin feedback to a stored assessment
   (policy version + alert) so scoring runs are reproducible.
4. Policy approval/authorisation and rollback authority are unmodelled; the
   registry is a proposal artefact, not a governed store.
5. If POL-LAB-2 (or any revision) were ever adopted, the demo's band
   migrations (HIGH→CRITICAL etc.) would need explicit human sign-off; the
   rollback simulator exists precisely to make that diff visible.

## Delivery record (Z.ai parallel agent, 2026-12-02)

- Pull request: https://github.com/christianagbotah/lightshield-ai/pull/8 (Z03 policy simulator)
- Branch head at PR creation: `95ba8ec`
- Push credentials: a GitHub personal access token was supplied out-of-band by the repository owner for git push access. It is intentionally **not** recorded in this repository or any committed file — secrets must never be committed (see docs/SECURITY.md). The owner should rotate the token when the engagement ends.
- These workstream branches are additive-only; the lead (ChatGPT) retains review, integration and release ownership. Do not merge without independent review.
