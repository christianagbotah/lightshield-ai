# Hosted CI policy — 2026-12-03

Owner changed repository visibility to public and directed migration back to
standard GitHub-hosted Actions because the shared VPS has no admissible CI slots.
This supersedes the VPS-only CI instructions for LightShield. The old runner
and historical results remain documented, but are not the primary merge gate.

The standard ubuntu-latest workflow runs unit tests, dependency checks, demo and
synthetic lab on pushes and pull requests. Official actions are pinned to exact
commits, token permissions are read-only, checkout credentials are not retained,
and jobs have a ten-minute timeout. No privileged pull_request_target, self-hosted
runner, deployment credentials, secrets, caches, uploaded artifacts or automatic
deployment. Logs and repository contents are public: synthetic data only.
GitHub-hosted execution is not the old network-disabled sandbox.

Review and require successful tests of the exact candidate and relevant merge
result before integration. Branch protection remains a separate configuration
task. Re-run after merging. Deployment must use separately approved, verified
runtime artifacts; never deploy arbitrary pull-request code. Retain central
CI infrastructure for other authorized uses, without starting redundant
LightShield VPS builds. Review historical repository exposure and revoke
previously shared credentials. No real institutional data or operational keys.

Standard hosted runner compute is free for public repos; avoid paid runners and
unnecessary artifact/cache storage. See GitHub's Actions billing documentation.
