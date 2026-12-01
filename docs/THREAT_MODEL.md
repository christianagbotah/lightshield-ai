# Initial threat model — review required
Scope: local synthetic lab only. No real account or identity data, no external targets, no live operational connectivity.
| Threat | Existing prototype control | Required enterprise control |
|---|---|---|
| Forged institution events | Synthetic source allowlist and lab HMAC verification | mTLS, asymmetric institution signatures, key rotation/revocation, HSM |
| Replay or conflicting identifiers | In-memory deduplication and conflict rejection | Durable tenant-scoped idempotency, timestamp policy, quarantine |
| Altered evidence | Hash chain against expected head | Independent signed anchoring, append-only storage, custody and access logs |
| False attribution | Alerts are leads with review required | Provenance, validation, appeals, least privilege, legal process |
| Service failure | Offline demo has no external dependencies | Redundant deployment, backpressure, fail-safe institutional policies, disaster recovery |
| Data leakage | Synthetic identifiers only | Data minimisation, encrypted storage, DLP, isolated tenants, audited export |
| Compromised operator | No containment or privileged live access | MFA, approval separation, immutable audit, privileged access controls |
| Model manipulation | No model or autonomous agent yet | Evaluated corpus, adversarial testing, drift monitoring, model rollback |
