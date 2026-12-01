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
- [ ] Implement durable tenant-scoped ingestion, signed event envelopes, replay protection, schema versioning, rate limits and event quarantine.
- [ ] Implement isolated persistence, authentication, MFA, role separation, case audit, retention and evidence export with signatures and external anchoring.
- [ ] Build scenario expansion and labelled synthetic corpus; measure false positives, latency, recall, and failure modes.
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
