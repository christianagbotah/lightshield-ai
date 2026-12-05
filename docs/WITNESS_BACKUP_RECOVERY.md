# Witness backup and recovery verification

This module creates a consistent SQLite backup of the synthetic evidence witness ledger using SQLite's online backup API. The destination must be a new file in an owner-controlled private directory. The resulting database is published atomically without overwriting an existing backup.

A separate Ed25519 recovery key signs a manifest that binds the database SHA-256, tenant, source and witness key identifiers, receipt count, last sequence, last head and last receipt digest. The recovery key must not be the source or witness signing key. The manifest and latest receipt digest must be retained independently of the VPS.

Offline verification checks the manifest signature, exact database bytes, SQLite integrity, tenant and key bindings, each stored receipt digest and signature, receipt-chain continuity, and an externally supplied expected receipt digest.

The backup contains witness receipt metadata, not the original audit event stream or source checkpoint payloads. It therefore proves integrity and continuity of the witness receipt ledger, but does not independently reconstruct or validate the original source audit. The source audit and checkpoint must be retained and verified through the separate Evidence V2 workflow.

An automated isolated restore drill is now included: restore verifies the signed manifest and external receipt pin before copying, refuses to overwrite an existing destination, reopens the restored witness database with the trusted source/witness keys, and accepts a subsequent prefix using the externally retained receipt digest. This validates the synthetic witness ledger only; it does not restore the source event database or original audit payloads. Production recovery acceptance is not claimed. Remaining steps are off-server storage verification, an independently administered restore drill, key rotation/historical key archive, recovery operator separation and a tested retention policy.
