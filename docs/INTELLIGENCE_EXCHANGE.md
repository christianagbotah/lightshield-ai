# Minimized intelligence exchange — synthetic lab v1

The local exchange prototype produces one immutable daily release per tenant,
source and completed UTC day, for one operator-configured synthetic recipient.
It summarizes distinct synthetic subjects in REVIEWED/CLOSED case snapshots,
counted separately for the three fixed rules. Only events from the named
institution on the requested day contribute. Counts below three (including zero)
are represented by null. No customer names, account identifiers, event IDs,
transaction amounts, precise timestamps, raw envelopes or evidence snapshots
are exported. A proposal is limited to the last 30 completed UTC days.
The 30-day constraint does not delete or expire previously proposed releases.

The authenticated analyst proposes a frozen summary. A different authenticated
supervisor can inspect the actual proposal and approve its exact SHA-256 digest.
Proposal and approval commitments are recorded transactionally in the tenant
audit chain. The approval signs a purpose-, recipient-, tenant-, source- and
day-bound body with an operator-configured Ed25519 lab key. Repeated approval
returns the same signed release only to the original approving supervisor, after
checking its signature and audit records. The recipient verifier requires
independently trusted signer and scope values. No automatic transmission,
cross-tenant queries, arbitrary filters or enforcement actions are introduced.

Threat boundary: the prototype reduces unnecessary disclosure; it is NOT
anonymous, private set intersection, differential privacy or a guarantee against
re-identification. Small-group suppression and a frozen release prevent some
simple differencing but overlapping categories, dates, side information and
multiple recipients/tenants may still reveal information. The signed object is
not encrypted and recipient binding does not prevent copying. Review status
means a case was reviewed, not that a person committed wrongdoing. The counts
are not a risk score or a basis for punishment. The store and signer are trusted
local lab components; the audit head is not independently anchored.

Before any real data exchange: independent privacy and threat assessment,
institution agreements and lawful purpose, vetted recipient authorization,
confidential authenticated transport, durable key custody and revocation,
external audit anchoring, reviewed aggregation/disclosure policy and
cross-release privacy budget, retention and cancellation policy, and operational
acceptance. Identity-level matching remains a separate unimplemented task.
