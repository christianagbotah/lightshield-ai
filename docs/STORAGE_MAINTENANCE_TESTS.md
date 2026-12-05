# Storage maintenance verification

The LightShield storage maintenance helper is intentionally limited to the canonical checkout and known regenerable synthetic outputs. It does not prune runtime releases or delete databases, customer records, credentials, backups, uploaded media, or other projects' files.

## Local verification

Run the focused safety tests:

```sh
python -m unittest tests.test_storage_maintenance -v
```

Run the full synthetic regression suite:

```sh
python -m unittest discover -s tests -v
python -m pip check
python -m lightshield.demo
python -m lightshield.lab
```

## Safety boundary

- The helper requires an authorized root execution context and exact canonical repository origin.
- It requires a clean checkout, a single registered worktree, existing CI/deployment locks, and no active process or open-file references into protected project paths.
- It uses dry-run by default. `--apply` only removes exact, ignored, allowlisted synthetic output files and recognized Python bytecode for tracked source files.
- It rejects symlinks, hard-linked files, unknown bytecode, non-synthetic report payloads, unignored files, unexpected owners/devices and non-private audit destinations.
- It does not implement runtime release pruning. A separate verified deployment integration is required before current/previous release cleanup can be automated.
- Never invoke this helper from unreviewed pull-request code or as a shared server-wide cleanup job.
