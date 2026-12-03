# Checkpoint
Version 0.1: isolated synthetic proof of concept. Next: CI evidence, threat model and secure event ingestion design. No real institutional integration or operational deployment. All unresolved production gates are recorded in EXECUTION_BACKLOG.md.

Version 0.2: lab-only HMAC envelope verification, source binding, in-memory replay rejection and initial threat model added. Durable replay protection, production signatures, independent threat model review and operational integrations remain open.

Version 0.3 (feature branch): SQLite lab ingestion, case review separation, audit chain, authenticated export, synthetic evaluation and integrated offline lab command. Real authorization, production key provisioning, database encryption, independently anchored custody and operational load testing are not complete. Caller-supplied roles are trusted local test objects only. The synthetic corpus deliberately contains a false-positive example; reported metrics are not production accuracy.

Lab tenant-bound envelope v2 now rejects cross-tenant replay, tenant-tag substitution and legacy unbound envelopes at durable ingestion. Production key issuance, rotation and revocation remain open.

Version 0.4: synthetic local identities, password + TOTP authentication, session expiry and revocation, transactional tenant and role checks, evidence-backed graph data, review-only risk triage and integrated authenticated case demonstration. Next: interactive graph UI, durable case evidence snapshots, enterprise identity design, and policy simulator. Local TOTP secrets are unencrypted in a private SQLite file; trusted operator provisioning, external independent evidence anchoring and real production identity integrations remain unresolved.

Version 0.5: core branch adds encrypted OTP seeds and case snapshots, source envelope preservation, Ed25519 checkpoint signatures and trust-boundary documentation. Z.ai workstreams Z01–Z03 are separate under issue #3. Next core tasks: evidence package interoperability, external anchor service design, bounded ingestion and institutional connector contract. Full storage encryption, key custody, production identity, independent timestamp and licensing remain outstanding.

2026-12-02 — CI migration: repository remains private, GitHub Actions disabled, dedicated network-isolated VPS CI installed. Verified baseline `a9b9cf2956579d6fe3e8aa8f95b1ae2a053ccdd2`: 57/57 tests, dependency check, demo and lab passed; GitHub exact-SHA status `lightshield/vps-ci` succeeded. See `docs/VPS_CI.md`. Future PRs must be reviewed and verified by this gate; no hosted workflows or artifact uploads. Automatic triggers, enforced branch protection, and deployment are not enabled.

2026-12-03 — Owner restored public repository visibility and selected standard GitHub-hosted CI. New synthetic-only read-only workflow proposed; actual hosted run required. Pending VPS-only statuses are not successful tests. No automatic deployment.
