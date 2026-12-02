# LightShield VPS CI — zero hosted-runner policy

The private repository uses an operator-controlled VPS test gate. GitHub Actions is disabled at repository level; the former hosted workflow is retained only as a non-executable reference outside `.github/workflows`. No new Actions artifacts are uploaded. GitHub remains the source-of-truth repository, PR review surface, and commit-status display. No GitHub-hosted runner or shared TradeOS runner is used.

## Verified baseline

On 2026-12-02, the VPS runner tested exact commit `a9b9cf2956579d6fe3e8aa8f95b1ae2a053ccdd2`: 57/57 unit tests, dependency check, synthetic demo, and integrated synthetic lab passed in 25.61 seconds; `lightshield/vps-ci` was published to GitHub as success.

## Trusted operation

- Dedicated service identity: `lwrun_lightshield` (non-root, no deployment credentials).
- Root-owned control directory: `/var/lib/lightshield-ci/control`; trusted installed runner: `/var/lib/lightshield-ci/control/run-ci`.
- The checked-in `ops/ci/vps-run-ci` is an auditable reference, not automatically installed or executed from an incoming PR. An authorized operator must review changes before installing any runner revision.
- Dependencies come from a reviewed, checksum-verified local wheelhouse; runtime package downloads are prohibited. No arbitrary dependency updates or package installations on the shared VPS.
- The runner accepts only an exact 40-character reviewed Git commit, serializes runs, archives the source, and executes it with a dedicated unprivileged identity in a network-disabled Bubblewrap namespace. The source archive and wheelhouse are read-only inside the namespace. There are no host application mounts, repository credentials, production secrets, or live institution connections in the test environment.
- The trusted outer process, not the test workload, publishes `lightshield/vps-ci` status against that exact SHA through the GitHub API. Test logs remain on the VPS. The runner fails closed if repository Actions is enabled, dependency hashes fail, or another run owns the lock.
- Test execution has a 180-second timeout, bounded captured output, and individual file-size/file-descriptor limits. This is an isolated synthetic test environment, not an independently certified hostile-code sandbox; reviewed commits only.

## PR and merge gate

1. Fetch the proposed branch and review its exact diff, dependencies, scripts, and tests. Do not run arbitrary unreviewed PRs.
2. On the authorized VPS, run `/var/lib/lightshield-ci/control/run-ci <reviewed-full-sha>`.
3. Confirm the exit code, local test log, and exact-SHA GitHub status `lightshield/vps-ci: success`. A missing, pending, or failed status is not a pass.
4. Merge only after review and verification; repeat CI against the exact merged `main` SHA. Record results in the development checkpoint and PR evidence.
5. Leave Actions disabled. Do not add hosted workflows, upload CI artifacts to GitHub, reuse another project's runner, or enable automatic execution from untrusted webhooks.

The status gate is an operator policy at present; automatic PR triggers, enforced branch-protection checks, production packaging and CD have not been enabled or verified. New dependencies require review and wheelhouse maintenance. Monitor disk usage and periodically archive/prune obsolete CI logs under the approved storage policy; no production data is involved.

## Shared VPS resource admission (2026-12-02)

Before creating a test workspace, the trusted runner checks live load, available memory and disk. It defers with exit 75 when one-minute load is at or above the CPU count, available RAM is below 4 GiB, disk free is below 40 GiB, or disk utilization reaches 85%. A deferred job has not passed; do not merge until the exact SHA receives successful CI. The guard is a conservative starting policy for LightShield only, not a global scheduler or hard cgroup limit. The dedicated lock still serializes LightShield jobs. Other projects must independently coordinate their workloads before a global queue is introduced.
