## What this checks

- Scope: Configuration-backup schedule coverage; assessment requires administrator-profile opt-in.
- Observed setting: Schedule enablement, kind, and days; known disabled is **Fail** even if days are unavailable.
- Requirement/default: Cover `VBR.RequiredConfigurationBackupDays` (default: all seven weekdays). Site policy may set one to seven unique days; this is not a Veeam mandate.
- Result: **Pass** when enabled and all required weekdays covered; **Fail** when disabled or known days omit a required day; **Investigate** for absent opt-in, missing/malformed evidence or invalid policy. Monthly/unsupported cadence is not weekday coverage.
- Not assessed: Whether a run completed or data is recoverable.

## References

- [configuration-backup schedule](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html)

## Remediation

1. Enable configuration-backup scheduling and select the days required by site policy, or adjust `VBR.RequiredConfigurationBackupDays` to an approved one-to-seven-day baseline.
2. Review Veeam's configuration-backup schedule guidance, then verify an actual successful run separately.

<!--- Results --->
%TestResult%
