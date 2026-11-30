## What this checks

- Scope: Online/current status for explicitly expected repository IDs.
- Observed setting: Expected-repository visibility and reported online/current state; empty or incomplete inventory is **Investigate**.
- Requirement: Every expected repository is visible and online/current.
- Result: **Pass** when all are online/current; **Fail** for any known unhealthy, offline, or outdated repository; **Investigate** for missing/unknown evidence without a known failure.
- Not assessed: Job execution, free capacity, or recoverability.

## References

- [repository settings](https://helpcenter.veeam.com/docs/vbr/userguide/backup_repo_edit.html)
- [rescan](https://helpcenter.veeam.com/docs/vbr/userguide/rescanning_backup_repositories.html)

## Remediation

1. Verify that the expected repositories are configured and visible to the assessment account.
2. Check availability and repository component state. Use Veeam's repository settings and rescan guidance. A rescan refreshes inventory; it does not fix a capacity shortage.

<!--- Results --->
%TestResult%
