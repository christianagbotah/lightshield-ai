# Synthetic institutional connector — signed envelope v3

This is a local laboratory interface, not a network service or authorization to
connect to a real institution. The v3 envelope uses Ed25519 with a fixed
domain-separation prefix. Its signed canonical JSON binds version, tenant,
institution, event fields, issuance time and key ID. The institution's private
key remains outside the intake store. Trusted operator configuration provides
public keys scoped to the exact synthetic tenant/source/key ID. Keys cannot
be reused across registry entries. The immutable registry accepts at most 64
entries; incoming events cannot create or activate keys.

At intake, the key must be enabled and currently within its configured validity
interval. The issuance timestamp must also be within that interval and within
the past 300 seconds or future 30 seconds. Opted-in sources cannot fall back to
the HMAC v2 format. Existing HMAC sources retain their original protocol.
The bounded ingestion limits and tenant/event identifier deduplication apply to
both formats. Retransmitting the same event never rewrites its original
signed envelope. Conflicting event data is rejected.

Rotation is modeled by trusted configuration replacement: retain the old public
key as disabled and add a new independent key. Existing stored evidence can
still be cryptographically checked under the historical issuance interval.
This does NOT provide a trustworthy historical revocation timeline, a
certificate authority, or evidence that an asserted issuance time was accurate.
A compromised historical key requires a documented trust/incident assessment.
Registry configuration must be consistent across processes, never silently
remove the last asymmetric key for an opted-in source, and retain historical
keys for custody. Production registry persistence, signed provisioning,
revocation distribution and independently trusted timestamps remain open.

The original signed envelope is stored without gateway re-signing, captured in
encrypted case snapshots, committed to the existing accepted-event fingerprint
and included in the audit-anchored v2 export. The Python package verifier can
receive both separately trusted HMAC keys and the connector registry for source
signature re-verification. If either trust input is supplied, all envelopes
must verify against the corresponding trust material; if neither is supplied,
verification checks the audit signer's attestation only. The standalone CLI
still verifies audit attestation, not independent institution signatures.

No live endpoint, mTLS, SSO, production credentials, real institution
connection, raw customer data, or external enforcement is introduced.
A future authorized pilot needs institutional agreements, privacy review,
independent key custody, authenticated transport, resilient queueing, load
tests and signed deployment acceptance.
