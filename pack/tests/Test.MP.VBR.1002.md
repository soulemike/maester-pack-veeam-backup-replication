## What this checks

- Scope: Online/current status for all API-visible repository state records by default. Nonempty `ExpectedRepositoryIds` override discovery; `ScopeMode = Explicit` requires a declared list.
- Observed setting:
  - Expected-repository visibility and reported online/current state.
  - Empty or incomplete inventory is **Investigate**.
- Requirement: Every expected repository is visible and online/current.
- Result:
  - **Pass:** All expected repositories are online and current.
  - **Fail:** Any expected repository is known to be unhealthy, offline, or outdated.
  - **Investigate:** Evidence is missing or unknown, with no known failure.
- Not assessed: Job execution, free capacity, or recoverability.

## Why this matters

- Operational relevance: API-visible state records are not a complete logical repository inventory; availability does not establish copy independence or recovery assurance.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Repository Settings](https://helpcenter.veeam.com/docs/vbr/userguide/backup_repo_edit.html)
- [Rescan](https://helpcenter.veeam.com/docs/vbr/userguide/rescanning_backup_repositories.html)

## Remediation

1. Verify that the expected repositories are configured and visible to the assessment account.
2. Check availability and repository component state. Use Veeam's repository settings and rescan guidance. A rescan refreshes inventory but does not fix a capacity shortage.

<!--- Results --->
%TestResult%
