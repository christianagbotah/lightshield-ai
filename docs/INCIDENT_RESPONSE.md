# Incident response — synthetic tabletop V1

This module records simulated exercises for independently reviewed lab cases.
It does not execute containment, send notifications, access external systems,
or change financial/customer accounts.

The case owner proposes a fixed, versioned three-step tabletop playbook
selected by the captured alert rule. The plan is bound to its tenant, case,
encrypted evidence snapshot digest, original analyst and reviewing supervisor.
The supervisor may approve or reject the exact plan digest. Only the assigned
analyst may record a simulated exercise outcome; only the assigned supervisor
may close a passed exercise. A rejected plan is terminal; a failed exercise
remains open for remediation. Retrying and revising plans require a separately
designed versioned workflow; V1 does not silently replace original decisions.

State is reconstructed from the tenant audit chain, without a separate mutable
incident state table. The case lifecycle projection must match the audit
history. Roles and sessions are checked transactionally in Portal. Every
transition is persisted before returning; audit capacity exhaustion rolls back
the operation. The original evidence is not altered. Auditor read access is
allowed, but other roles are restricted to the assigned case operators.

The selected steps and outcome are tabletop assertions, not operational proof.
The local audit chain has no independent external anchor; a privileged
database writer could rewrite and rehash history. Playbook changes require
version compatibility with existing plans. Evidence export includes the audit
entries, but the general offline verifier does not yet independently replay
incident transitions. No real response runbooks, integrations, recovery
verification, or production approval are claimed.
