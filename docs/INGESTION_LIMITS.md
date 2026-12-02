# Bounded ingestion — synthetic lab
The v2 SQLite schema adds an indexed quarantine and one persistent attempt-budget
row per configured tenant. Existing events and audit records are retained.
The trusted store constructor sets limits; defaults are 1,000 events, 1,000
quarantine entries, 10,000 audit records, 600 ingestion attempts per fixed
minute, and a 1,000-entry audit reserve for authenticated workflows. The
existing per-source accepted-event rolling rate limit still applies.

The byte entry point ingest_json rejects inputs above 16 KiB before JSON
decoding, denies duplicate fields and accepts only a bounded envelope schema.
All attempted ingestion, including duplicates and malformed requests, is charged
to the tenant attempt budget before persistence. Canonical valid-shaped
envelopes are fingerprinted; malformed/oversized inputs get a fixed marker
rather than a claim that the full invalid payload was hashed. Concurrent
connections serialize admission in BEGIN IMMEDIATE transactions. Clock rollback
cannot replenish the budget.

Ingestion returns explicit capacity denials without extending quarantine or audit
past their ceilings. These denials are not individual custody records. No old
audit records or evidence are silently deleted. An exhausted audit ledger blocks
further audited state transitions; preserve and externally anchor it before
implementing rotation. These caps are tenant-local, not database-wide or
distributed. Trusted constructor configuration must be consistent across
connections. There is no public network endpoint, external alert transport,
WAL/disk quota, durable suppression counter, or automated retention deletion.
Identity and other audited operations may consume the remaining reserve.
Deployment requires independently reviewed resource isolation, monitoring,
archive/retention policy and realistic load validation.
