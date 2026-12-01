# Trust boundaries and safety
- Development-only synthetic data, no live credentials, financial customer information, network sensors or external incident attribution.
- No offensive testing against real systems. No autonomous freezing, denial of access or blocking.
- Production gates: institution authorization, regulatory and legal review, threat model, data minimization, independent security assessment, signed events, identity and tenant isolation, encryption and HSM-backed keys, retention rules, audit and legal chain of custody, documented human approvals and appeals.
- Shared VPS is only a development workspace; no public listener, reverse proxy, service or database installation.
- Production requires separated institutional gateways and independent recovery, not one shared VPS.
