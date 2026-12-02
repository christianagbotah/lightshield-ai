# Independently verifiable synthetic evidence — v2

The authenticated auditor export records a canonical SHA-256 payload commitment as
the final audit entry, then signs the complete audit checkpoint with a trusted
local Ed25519 lab signer. The package contains the versioned report, tenant-scoped
case lifecycle, captured snapshots, original source envelopes, audit records and
detached checkpoint. It contains no signing private key, vault key, or HMAC source key.

The verifier checks an independently obtained trusted public key and expected
audit head; it does not accept trust material solely from the package. It verifies
the checkpoint, final payload commitment, deterministic report, case lifecycle,
snapshot completeness and capture digests, original event-envelope fingerprints
and tenant bindings. A separately provisioned source-key mapping may optionally be
provided to the Python verifier for HMAC re-verification. Without it, source
envelope authenticity rests on the audit signer's attestation, not independent
institution signatures. A historic trusted head validates a historic package;
a newer externally recorded head rejects stale replay.

Offline invocation:

```sh
python -m lightshield.verify_evidence evidence.json --trusted-key-file trusted.pub \
  --tenant LAB-A --expected-head independently_recorded_sha256_head
```

The key file contains the independently obtained 32-byte Ed25519 public key as
64 hexadecimal characters. The head argument must be a 64-character hex digest.
Exit 0 means verification succeeded; exit 1 means rejection. The verifier rejects
duplicate JSON keys, oversized inputs, inconsistent lifecycle records, missing
snapshots, and payload alteration. It does not reverify HMACs on the CLI.

Lab caps: 1,000 events, 500 cases, 10,000 audit records and 16 MiB canonical package.
These caps are not a complete storage/ingestion quota. v2 is intentionally strict:
legacy cases without snapshots require a separate documented migration; they are
not silently accepted. Report recomputation assumes the v2 correlation algorithm
is retained; future rule/schema versions need compatible versioned verification.

The integrated lab generates ephemeral signing keys, verifies v1 and v2, and
publishes aggregate verification status only. Actual case exports contain sensitive
evidence in plaintext after authorized decryption; do not publish them to preview
hosting. Encrypt transfers and use access-controlled storage. An independently
trusted key/head must be distributed outside the package. A compromised signer or
unanchored audit history is not addressed by this prototype. No legal custody
certification, external timestamp authority, institutional integration or real
customer-data approval is claimed.

Connector extension: source envelopes may now be HMAC v2 or Ed25519 v3.
For mixed exports pass both trusted source_keys and connector_keys to the Python
verifier. See INSTITUTION_CONNECTOR.md. The standalone CLI remains an
audit-attestation verifier, not a source-signature verifier.
