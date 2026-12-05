# Checkpoint
Version 0.1: isolated synthetic proof of concept. Next: CI evidence, threat model and secure event ingestion design. No real institutional integration or operational deployment. All unresolved production gates are recorded in EXECUTION_BACKLOG.md.

Version 0.2: lab-only HMAC envelope verification, source binding, in-memory replay rejection and initial threat model added. Durable replay protection, production signatures, independent threat model review and operational integrations remain open.

Version 0.3 (feature branch): SQLite lab ingestion, case review separation, audit chain, authenticated export, synthetic evaluation and integrated offline lab command. Real authorization, production key provisioning, database encryption, independently anchored custody and operational load testing are not complete. Caller-supplied roles are trusted local test objects only. The synthetic corpus deliberately contains a false-positive example; reported metrics are not production accuracy.

Lab tenant-bound envelope v2 now rejects cross-tenant replay, tenant-tag substitution and legacy unbound envelopes at durable ingestion. Production key issuance, rotation and revocation remain open.

Version 0.4: synthetic local identities, password + TOTP authentication, session expiry and revocation, transactional tenant and role checks, evidence-backed graph data, review-only risk triage and integrated authenticated case demonstration. Next: interactive graph UI, durable case evidence snapshots, enterprise identity design, and policy simulator. Local TOTP secrets are unencrypted in a private SQLite file; trusted operator provisioning, external independent evidence anchoring and real production identity integrations remain unresolved.

Version 0.5: core branch adds encrypted OTP seeds and case snapshots, source envelope preservation, Ed25519 checkpoint signatures and trust-boundary documentation. Z.ai workstreams Z01–Z03 are separate under issue #3. Next core tasks: evidence package interoperability, external anchor service design, bounded ingestion and institutional connector contract. Full storage encryption, key custody, production identity, independent timestamp and licensing remain outstanding.

2026-12-02 — CI migration: repository remains private, GitHub Actions disabled, dedicated network-isolated VPS CI installed. Verified baseline `a9b9cf2956579d6fe3e8aa8f95b1ae2a053ccdd2`: 57/57 tests, dependency check, demo and lab passed; GitHub exact-SHA status `lightshield/vps-ci` succeeded. See `docs/VPS_CI.md`. Future PRs must be reviewed and verified by this gate; no hosted workflows or artifact uploads. Automatic triggers, enforced branch protection, and deployment are not enabled.

2026-12-02 — Added a conservative VPS CI admission guard to defer new LightShield test workloads during resource contention. Five policy checks passed; actual workload admission depends on live host capacity. No other repository or service changed.

2026-12-02 — Candidate branches #9 and #10 implement v2 evidence export and bounded ingestion (66 and 73 local tests respectively). Central CI exact-head verification pending. Institutional connector candidate adds Ed25519 source envelopes with tenant/key/freshness binding and original-signature custody; static key configuration only. Z01–Z03 corrections requested on PRs #6–#8. No production merge or institutional connections authorized.

2026-12-02 — Institutional connector PR #11 (81 local tests) pending isolated CI. Next candidate: minimized daily synthetic intelligence exchange, frozen proposals, independent supervisor approval, source/recipient binding and signed aggregate only. No identity-level linkage or external sharing.

2026-12-02 — Incident-response tabletop candidate follows PR #12. Fixed case-evidence-bound plans, independent approval and simulated closure only. Z01–Z03 remote heads unchanged; Z.ai reports local Z01 corrections pending canonical integration. No operational containment or external incident response.

2026-12-03 — Evidence witness candidate stacked on PR #13. Ten focused witness tests passed locally (0.412 s), including signed fork, rollback, stale pin, restart, tenant/key substitution, and Evidence V2 binding. The previous 99-test suite was verified on PR #13, not rerun in this round because VPS resources remain constrained. Hosted CI PR #14 still failed before job creation; no replacement VPS build queued. Z.ai corrections archive not received. No production merge or deployment.

2026-12-03 — Storage policy candidate stacked on evidence witness. Project has no deployed runtime releases. Maintenance restricted to ignored, known synthetic outputs and bytecode under canonical checkout, guarded by existing CI locks and process checks. Retain development dependencies and verification logs pending hosted CI recovery. Production artifact retention/rollback integration remains a predeployment gate.


2026-12-05 — GitHub-hosted CI is operational again on `feat/restore-hosted-ci`; two hosted runs passed at `011b8348840e4b08dbf948e3ab78954a9bf9164c`. The same read-only, pinned-action workflow has been added to the latest stacked candidate `feat/vps-storage-policy` for full-tree verification. Shared VPS currently reports 80% root filesystem utilization (65 GiB available); no further LightShield cleanup candidates identified. Z.ai Z004/Z005 archive remains unavailable in the canonical checkout; PRs #6–#8 unchanged. No merges or production deployment authorized by this checkpoint.

2026-12-05 — Storage maintenance hardened to require the private root-owned audit destination; six focused tests now cover path containment, symlink/hard-link rejection, allowlisted synthetic artifacts and rejection of non-synthetic output. Latest full-stack candidate hosted CI is passing; awaiting the rerun after these maintenance changes.

2026-12-05 — Initial hosted run with new storage tests exposed two fixture-only errors: tests referenced the VPS's absolute root on GitHub runners. Fixtures now substitute their isolated temporary repository root; production ownership/device checks are unchanged. Rerun required before acceptance.

2026-12-05 — Hosted CI run #24 (commit `456bb7a`) exercised 115 tests and found two test-fixture errors because the temporary test root was not assigned to the helper's configurable ROOT. Corrected both fixtures without relaxing production checks. CI workflow now also supports manual dispatch; final rerun pending.

2026-12-05 — Evidence witness now reconciles a committed receipt when its acknowledgement is lost, using the exact checkpoint and original externally pinned predecessor digest. Delayed retries after a later receipt are idempotent; same-sequence substitutions are rejected. Two regression tests added; hosted rerun pending.

2026-12-05 — Started witness backup/recovery vertical slice on a branch stacked above the hosted-CI-verified storage-policy candidate. Adds an atomic private SQLite backup, independent Ed25519-signed manifest, external receipt pin, and offline verification of each stored witness receipt. Hosted verification pending; no real production backup or restore is claimed.

2026-12-05 — Added verified witness restore: validates signed manifest and external receipt pin before copying, refuses overwrite, reopens with trusted keys and accepts a subsequent audit prefix. Isolated restore test and hosted run pending. This restores the witness receipt ledger only, not original source audit payloads or event databases.
