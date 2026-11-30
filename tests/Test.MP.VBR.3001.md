## What this checks

- Scope: Freshness for explicitly expected job and protected-object IDs only.
- Observed setting: Object-scoped points correlate `backupId` → backup `id` → expected `jobId`; use offset-aware `creationTime` (`backupObjectId` is not required).
- Requirement/default: Every declared object has a correlated restore point no older than the configured age limit; pack default is **26 hours** (not a Veeam requirement).
- Result: **Pass** with recent correlated evidence for each object/job; **Fail** for a stale correlated point; **Investigate** for missing IDs/links/evidence or missing, unknown, future-dated, or invalid-offset timestamps.
- Not assessed: Full inventory coverage, job success by itself, or restore proof.

## References

- [backup properties](https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html)

## Remediation

1. Confirm the expected job/object declarations and investigate missing or stale correlated points.
2. If appropriate, run the approved backup and review Veeam's backup properties guidance. Test restore separately.

<!--- Results --->
%TestResult%
