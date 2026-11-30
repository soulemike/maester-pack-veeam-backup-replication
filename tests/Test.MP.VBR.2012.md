## What this checks

- Scope: Explicitly selected jobs subject to approved automatic, day-based scheduling. Scope `ExpectedJobIds` per test; approved manual/chained jobs need not be included.
- Observed setting: Expected-job inventory, job enablement, automatic execution, schedule enablement, supported schedule kind, and configured days.
- Requirement/default: Each scoped job is enabled, automatic, and scheduled for every `VBR.RequiredJobBackupDays` (default: all seven weekdays); extra days are allowed.
- Result: **Pass** when all scoped jobs meet the requirement; **Fail** for known disabled job/execution/schedule or missing required day; **Investigate** for missing/unknown inventory, schedule evidence, unsupported cadence, or invalid policy.
- Not assessed: Whether a scheduled run completed or is recoverable. Manual/chained or other unsupported cadence is not inferred to provide weekday coverage.

## References

- [Agent job schedule](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_schedule.html)

## Remediation

1. Verify the expected-job inventory, enable automatic execution and apply approved weekday coverage; adjust `VBR.RequiredJobBackupDays` to a site-approved baseline where appropriate.
2. Review Veeam's Agent job schedule guidance, then check execution results separately.

<!--- Results --->
%TestResult%
