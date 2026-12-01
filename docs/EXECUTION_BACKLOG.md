# Execution backlog
Completion requires evidence; prototypes are not production acceptance.

## P0 — isolated lab
- [x] Establish synthetic event schema and source allowlist.
- [x] Implement deterministic correlation: authentication anomalies, linked transfers, ledger mismatches.
- [x] Implement idempotent event replay, evidence hashing and head verification.
- [x] Create responsive offline dashboard and JSON report.
- [x] Add automated tests and CI definition; remote CI outcome tracked separately.
- [x] Draft initial threat model and lab-only source-bound HMAC envelopes with in-memory replay rejection.
- [ ] Independent threat model review and dependency/secret scanning.
- [x] Lab SQLite ingestion, tenant-scoped queries, HMAC verification, durable deduplication, schema version, per-source accepted-event rate limit and quarantine fingerprints; tenant-bound HMAC envelope v2.
- [ ] Production tenant-specific key provisioning, global resource limits, quarantine retention, concurrency/load validation and asymmetric signature rotation.
- [x] Lab case lifecycle, trusted-caller role checks, independent review, audit chaining and HMAC evidence export verification.
- [ ] Implement real authenticated identities, MFA, enforceable tenant authorization, retention, encrypted evidence storage, asymmetric signing and external anchoring.
- [x] Initial labelled synthetic scenario corpus with explicit legitimate-transfer false-positive case and precision/recall/timing metrics.
- [ ] Expand independent corpus, load and failure testing; validate representative data only under written authority.
## P1 — defensive intelligence
- [ ] Develop privacy-preserving institutional identity correlation with reviewed data-sharing design.
- [ ] Connect approved lab-only security telemetry; develop correlation rules and threat feeds with provenance.
- [ ] Build transaction-risk policy simulator, review workflows, analyst feedback, appeals and policy rollback.
- [ ] Add case management, timelines, relationship visualizations, notifications and reporting.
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
