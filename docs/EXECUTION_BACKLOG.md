# Execution backlog
Completion requires evidence; prototypes are not production acceptance.

## P0 — isolated lab
- [x] Establish synthetic event schema and source allowlist.
- [x] Implement deterministic correlation: authentication anomalies, linked transfers, ledger mismatches.
- [x] Implement idempotent event replay, evidence hashing and head verification.
- [x] Create responsive offline dashboard and JSON report.
- [x] Add automated tests and dedicated VPS-only CI; GitHub Actions disabled, baseline exact-SHA status verified. See `docs/VPS_CI.md`.
- [ ] Evaluate approved automatic CI triggers and enforced PR gate without paid hosted runners or execution of unreviewed commits.
- [x] Draft initial threat model and lab-only source-bound HMAC envelopes with in-memory replay rejection.
- [ ] Independent threat model review and dependency/secret scanning.
- [x] Lab SQLite ingestion, tenant-scoped queries, HMAC verification, durable deduplication, schema version, per-source accepted-event rate limit and quarantine fingerprints; tenant-bound HMAC envelope v2.
- [ ] Production tenant-specific key provisioning, global resource limits, quarantine retention, concurrency/load validation and asymmetric signature rotation.
- [x] Lab case lifecycle, trusted-caller role checks, independent review, audit chaining and HMAC evidence export verification.
- [x] Local lab password authentication (scrypt), TOTP MFA, replay prevention, account lockout, hashed session tokens, expiry/revocation and transactional role/tenant authorization facade.
- [x] Lab AES-GCM OTP and case snapshot encryption, original signed-envelope capture, snapshot audit linkage and Ed25519 checkpoint verification.
- [x] Synthetic v2 evidence package: audit-committed report, lifecycle and complete snapshots/envelopes, detached signature and offline verification with independently supplied trust inputs; see `docs/EVIDENCE_EXPORT_V2.md`.
- [ ] Independent checkpoint distribution, institution asymmetric signatures, versioned rules/verification, encrypted evidence transfer and external custody acceptance.
- [x] Draft enterprise OIDC/SSO identity architecture for review.
- [ ] Enterprise OIDC/SSO integration, phishing-resistant MFA, secure operator enrollment and recovery, HSM/key custody, distributed throttles, retention, encryption of remaining event storage and independent external anchoring.
- [x] Initial labelled synthetic scenario corpus with explicit legitimate-transfer false-positive case and precision/recall/timing metrics.
- [ ] Expand independent corpus, load and failure testing; validate representative data only under written authority.
## P1 — defensive intelligence
- [ ] Develop privacy-preserving institutional identity correlation with reviewed data-sharing design.
- [ ] Connect approved lab-only security telemetry; develop correlation rules and threat feeds with provenance.
- [x] Initial review-only risk triage with explicit ambiguous-beneficiary handling and no automated action.
- [ ] Versioned configurable transaction-risk policies, analyst feedback, appeals and policy rollback.
- [x] Evidence-backed synthetic relationship graph and timeline data with authenticated access.
- [x] Durable encrypted case evidence snapshots with supervisor integrity gate in custody-enabled lab.
- [ ] Interactive graph UI (Z01), notifications and operational reporting.
- [ ] Build evaluated ML models and monitoring for drift, explainability and adversarial inputs.
- [ ] Add incident response playbooks, approval gates and recovery exercises.
## P2 — enterprise and pilot
- [ ] Define FICSOC/CSA interoperability requirements and obtain written pilot permissions.
- [ ] Implement secure institutional connector SDK, mTLS, RBAC, SSO, observability, segmented infrastructure and resilience.
- [ ] Establish data protection, licensing, evidence handling and third-party assessment requirements.
- [ ] Execute authorized pilot, load tests, recovery validation, security assessments and independent acceptance.
## P3 — national expansion
- [ ] Citizen reporting and verified warnings, multilingual accessibility, mobile and USSD feasibility.
- [ ] Commercial licensing, deployment management, institutional onboarding, SLA, support and audit exports.
- [ ] Multi-site production infrastructure and independent disaster recovery; regulatory approval before live integration.

## Core follow-up — 2026-12-02
- [x] Bounded synthetic ingestion, durable attempt budget, per-tenant event/quarantine/audit caps, duplicate-field rejection, concurrent admission tests; see docs/INGESTION_LIMITS.md.
- [ ] Database-wide resource bounds, audited suppression monitoring, externally anchored retention/rotation, distributed throttling and failure/load qualification.
- [ ] Review Z01/Z02/Z03 separately, then integrate on verified commits; no hosted CI.

- [x] Synthetic Ed25519 institutional connector v3, key-scoped admission, freshness, HMAC downgrade rejection, original signature custody and mixed-source offline verification. See docs/INSTITUTION_CONNECTOR.md.
- [ ] Durable independently governed key registry, mTLS transport, external key custody, trusted timestamps, revocation distribution and institutional pilot approval.

- [x] Minimized synthetic intelligence exchange: frozen daily aggregates, small-group suppression, independent authenticated approval, signed recipient-bound release and audit commitments. See docs/INTELLIGENCE_EXCHANGE.md.
- [ ] Independently reviewed disclosure controls, encrypted transport, recipient governance, retention and privacy-preserving identity matching feasibility.

- [x] Synthetic incident tabletop: case-bound fixed playbooks, assigned analyst/supervisor, exact-digest approval, rejection, exercise outcome, audit replay and closure gates. See docs/INCIDENT_RESPONSE.md.
- [ ] Versioned remediation retries, independently verified recovery evidence, incident replay in offline evidence verifier, external audit anchoring and authorized operational response design.

## Core follow-up — 2026-12-03
- [x] Offline synthetic evidence witness: independently configured source/witness keys, prefix-extension verification, signed chained receipts, external previous-receipt pin, persistent monotonic acceptance and Evidence V2 binding tests. See docs/EVIDENCE_WITNESS.md.
- [ ] Independent operator/key custody and receipt retention, confidential authorized transport, key rotation, lost-acknowledgement reconciliation, trusted timestamp and recovery acceptance.
- [ ] Hosted CI restoration PR #14 remains unverified; Z004/Z005 archive receipt and integration outstanding. Supersede VPS-only build policy with owner-directed hosted CI when verified.

## VPS storage governance — 2026-12-03
- [x] Project-scoped audit, canonical source preservation, two-release retention policy and dry-run/explicit-apply maintenance for generated synthetic files; see docs/VPS_STORAGE_POLICY.md.
- [ ] Restore hosted CI, then review retirement of redundant local development dependencies and legacy runner with verified recovery evidence.
- [ ] Before first runtime deployment, implement locked release inventory, published immutable artifact checksums, verified rollback and post-health retention; no release deletion until those gates exist.
- [ ] Integrate operator-reviewed storage maintenance with future deployment and existing read-only central monitoring; no new shared deletion job.


## 2026-12-05 — hosted CI and stacked integration checkpoint

- [x] Add storage-maintenance regression tests for path-boundary enforcement, symlink/hard-link rejection, exact synthetic-output allowlisting, unknown bytecode retention and non-synthetic output rejection; require private audit destination ownership/mode.
- [x] Restore a pinned-action, read-only GitHub-hosted synthetic CI workflow on `feat/restore-hosted-ci`; two consecutive hosted runs passed on `011b8348840e4b08dbf948e3ab78954a9bf9164c`.
- [x] Add the same workflow to the latest stacked core candidate `feat/vps-storage-policy` so the complete connector → exchange → incident response → evidence witness → storage-policy tree receives hosted verification.
- [ ] Verify the complete stacked candidate's hosted test, dependency, demo and integrated-lab jobs before considering any merge.
- [ ] Reconcile Z.ai Z01–Z03 archive into canonical branches; archive has not yet been received in this execution environment.
- [ ] Keep PRs #9–#16 unmerged until exact heads have independent hosted checks and code review; retain dependency order.

- [x] Correct hosted-runner test fixtures to use isolated temporary repository roots; retain the production path/device ownership checks.

- [ ] Complete hosted regression rerun after correcting the two test-only fixture path failures; do not accept the stack until exact-head checks pass.

- [x] Add idempotent witness lost-acknowledgement reconciliation bound to the exact checkpoint and original predecessor pin, including delayed retry after a later receipt; reject same-sequence substitutions.
- [ ] Add key-rotation handover with old/new key dual authorization and independent trust-root update; retain historical receipt verification under archived public keys.

## P0 — backup and recovery
- [x] Add atomic private SQLite witness backup, separately signed manifest, independent external receipt-pin verification and complete signed receipt-chain validation for synthetic witness backups.
- [x] Add an automated isolated restore drill that verifies manifest/pin, refuses overwrite, reopens the restored witness database and accepts a subsequent prefix.
- [ ] Perform an independently administered off-server restore drill; verify off-server manifest and trusted-key retention; validate key-rotation and historical-key archive before production use.
