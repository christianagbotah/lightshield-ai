# LightShield AI VPS storage policy

## Source and release authority
GitHub canonical repository is the source authority. Keep standard hosted CI
and versioned checksum-verified release assets; never publish credentials,
databases, private configs, customer records or operational evidence.
No visibility change is authorized by this policy. The VPS is intended for
verified runtime artifacts, not a build farm. Current project is a synthetic
lab with no deployed production/staging releases or application database.
Do not mistake the offline UI preview branch or its source ZIP for a production
release. Do not deploy or prune releases until the release gate is implemented.

## Retention contract per environment
Keep the current verified release and the previous known-good release, including
all runtime dependencies needed for rollback. Hold additional releases only with
documented migration/investigation/compatibility reasons. Future deployment
must lock the environment, verify downloaded release checksums and compatibility,
activate atomically, health-check, and record both immutable current/previous
release identities. Only after successful health checks and verified restoration
assets may maintenance consider superseded releases. Unknown references,
unverified artifacts, missing rollback proof, active processes and incomplete
ownership checks deny deletion. Never infer obsolete status by age alone.
Automatic release pruning is not enabled because no deployment/release manifest,
verified release assets or rollback procedure exists yet.

## Implemented maintenance
Authorized operator uses `python3.11 ops/maintenance/storage.py` (dry run),
then `--apply` only after reviewing the plan. Exact project-owned generated
synthetic output and verified CPython 3.9 and 3.11 caches with preserved tracked source only; no force removal, no recursive
deletion, no symlink traversal, no tracked/untracked source removal.
Checks canonical origin, clean checkout, one worktree, file ownership/type,
ignored-file status, known synthetic output shape, and active process references.
Coordinates with existing scheduler and legacy runner locks plus a project
maintenance lock. Do not run concurrent direct development commands or
deployments outside these locks; process inspection is a point-in-time guard.
Audit report is private and contains per-directory allocated bytes and paths.
Unknown files and retained dependencies are left untouched. No new global
cron, timer or service is created. Use the existing read-only VPS storage
monitor to trigger operator-reviewed maintenance; do not make monitoring
automatically delete data. Future deployment integration must take the same
project lock and add verified release inventory/health/rollback contracts.

## Retention exceptions and protected resources
One canonical development checkout is retained pending hosted CI recovery and
agent patch reconciliation. The local virtual environment and checksum-pinned
legacy wheelhouse remain for focused lab verification and reproducibility.
Historical CI logs and manifests are verification evidence, not disposable
cache. Keep all source, history, configs, keys, database files, audit records,
backups and unique changes. No backup or log deletion is authorized; there is
no active project runtime log rotation to configure. Keep sensitive operational
audit records outside the public repository. Once hosted CI is verified,
review retirement of the local development environment and legacy runner
separately, with recovery proof.

## Thresholds
Below 65% healthy; 65–75% monitor; 75–85% warning and proactive cleanup;
85–90% mandatory verified cleanup; 90% or above critical storage incident.
Do not sacrifice protected data or rollback availability to hit thresholds.
