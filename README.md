# LightShield AI
Independent Lightworld Technologies defensive financial cybersecurity prototype.

## Run locally
Python 3.11+; install the pinned cryptography dependency in a project-local environment.
```sh
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --only-binary=:all: -r requirements.txt
python -m unittest discover -s tests -v
python3 -m lightshield.demo
```
Open build/index.html locally. build/report.json contains synthetic evidence.
The demo uses nine fictional events, three fictional institutions and deterministic detection rules. It makes no network requests, does not accept live data, and never executes containment. No ML model has been trained or validated.

The SHA-256 chain detects changes against a trusted head; it does not establish legal custody, independent anchoring or authorship. It is not a production evidence vault.

See docs/EXECUTION_BACKLOG.md, docs/SECURITY.md and docs/CHECKPOINT.md.

## Integrated synthetic lab
```sh
python3 -m lightshield.lab
python3 -m lightshield.evaluate
```
The integrated run creates a temporary private SQLite database and random ephemeral keys; it verifies the export internally, then writes a summary and evaluation to build/. It is not a persistent service. The store is logically scoped by tenant but requires real authentication, production tenant-specific key provisioning, encryption, retention controls and resource limits before accepting untrusted input. Trusted caller roles are not authenticated user identities.

The v0.4 local lab demonstrates password + TOTP MFA, expiring opaque sessions and tenant-scoped role checks through the Portal facade. It is not a network service; trusted operator enrollment and raw store access must never be exposed to remote callers. OTP keys are stored unencrypted in the private lab database. Graph data represents observed synthetic relationships only, not attribution; risk scores are illustrative rules and never execute a financial action.

Version 0.5 adds AES-GCM encryption of synthetic OTP seeds and case snapshots, original envelope capture, and Ed25519 checkpoint verification. Initialize Identity with an explicitly supplied Vault. See docs/EVIDENCE_CUSTODY.md for migration and trust limitations and docs/ENTERPRISE_IDENTITY_DESIGN.md for the proposed production identity boundary.

## CI policy

LightShield remains private. GitHub Actions is disabled; reviewed commits are tested by a dedicated, network-isolated VPS runner. The exact-SHA `lightshield/vps-ci` commit status is the CI evidence. See [the VPS CI runbook](docs/VPS_CI.md). No GitHub-hosted runner or artifact upload is used.
