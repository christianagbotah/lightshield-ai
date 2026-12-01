# LightShield AI
Independent Lightworld Technologies defensive financial cybersecurity prototype.

## Run locally
Python 3.10+; no external dependencies.
```sh
python3 -m unittest discover -s tests -v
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
