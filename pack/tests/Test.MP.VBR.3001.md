## What this checks

- Scope: All objects discovered from API-visible supported jobs' backups by default. Nonempty job/object lists override their axes; Explicit mode requires declared scope. With explicit objects and automatic jobs, only correlated jobs are evaluated.
  - At most 100 unique protected-object IDs, deduplicated case-insensitively. Empty visible scope or ambiguity Investigates; exceeding collection limits Errors rather than silently truncating.
  - Combined point collection is bounded to 100,000 records; exceeding it is Error, not a partially assessed scope.
- Observed setting:
  - Correlate object-scoped points by `backupId` → backup `id` → expected `jobId`.
  - Use offset-aware `creationTime`. `backupObjectId` is not required.
- Requirement/default: Every declared object has a correlated restore point no older than the configured age limit. The pack default is **26 hours**, not a Veeam requirement.
- Result:
  - **Pass:** Recent correlated evidence exists for each object and job.
  - **Fail:** A correlated point is stale.
  - **Investigate:** IDs, links, or evidence are missing, or timestamps are missing, unknown, future-dated, or have an invalid offset.
- Not assessed: Full inventory coverage, job success by itself, or restore proof.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Recent correlated restore points provide an operational indicator of backup creation and maintenance under PR.DS-11, not integrity or recovery-test evidence. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Supporting):** Observed restore-point freshness supports reviewing CP-9 backup operations, but the configured age allowance is not a measured business RPO. Source version: Revision 5, control catalog Release 5.2.0.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Backup Properties](https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html)

## Remediation

1. Confirm the expected job/object declarations and investigate missing or stale correlated points.
2. If appropriate, run the approved backup and review Veeam's backup properties guidance. Test restore separately.

<!--- Results --->
%TestResult%
