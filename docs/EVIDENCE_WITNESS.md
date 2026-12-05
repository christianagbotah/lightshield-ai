# Offline evidence witness — synthetic lab V1

A separately configured local witness verifies the source's signed checkpoint
and complete audit chain before issuing its own Ed25519 receipt. The receipt
binds tenant, source and witness key fingerprints, audit sequence, audit head,
exact checkpoint digest and previous receipt digest. The source and witness
must have distinct keys. Each witness database is pinned to one tenant and
one pair of keys. Incoming messages cannot provision or replace trust keys.

The caller must supply an independently retained expected previous receipt
digest on every acceptance, including exact retries. The all-zero digest
is valid only for a genuinely empty witness. The current database head must
match that pin inside a serialized SQLite transaction. An extension must
contain the previously witnessed audit head at its original sequence.
Rollback, conflicting histories, stale writes, altered receipts and scope
mismatches are denied. An exact repeat against the current pin returns the
original signed receipt. A lost acknowledgement requires a separate
authenticated reconciliation process; do not reset the pin to zero.

The witness stores signed receipts and digests, not the raw audit or signing
private keys. Raw audit is nevertheless supplied to the local verifier and
must be treated as sensitive. SQLite WAL with FULL synchronous commits
supports local durability, not independent disaster recovery. Inputs are
synthetic only; this is a trusted local interface, not an untrusted network
endpoint. The audit count is capped at 10,000. No automatic key generation,
network transport, production data, deployment or third-party service is
introduced.

## Offline verification

First verify the witness receipt against independently obtained witness and
source public keys, expected tenant, source checkpoint and audit, and expected
receipt digest. Then verify the Evidence V2 package against the witnessed
audit head and separately provisioned source verification material. A valid
receipt alone does not verify the package payload or source institution
signatures. The latest independently retained receipt digest is needed to
detect stale replay; a historical pin proves only the historical checkpoint.

## Outstanding trust boundaries

Separate local database and signer do not constitute independent institutional
custody. Independent receipt retention, trusted key custody, authenticated
confidential transport, operator authorization, signed key rotation, recovery
and reconciliation, externally verified timestamps, audit minimization and
independent assessment remain required. A compromised source signer before
anchoring, compromised witness signer, or rollback of both database and
external pin is not solved. Witness receipts attest a chain commitment, not
the truth of every underlying event or a legal chain-of-custody certification.


### Lost-acknowledgement recovery

If a receipt transaction commits but its response is lost, a retry with the original externally retained predecessor digest and the exact same checkpoint is reconciled to the already stored receipt. Reconciliation is idempotent, including a delayed retry after a later prefix has been witnessed. A same-sequence checkpoint substitution, altered audit prefix, changed tenant or signer, or mismatched predecessor pin is rejected. The witness does not create a second receipt for a retry. This does not replace independently protected storage of the current receipt digest.
