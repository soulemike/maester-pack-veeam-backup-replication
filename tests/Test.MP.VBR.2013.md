## What this checks

- Scope: Current supported backup health-check enablement setting.
- Observed setting: Enabled, disabled, or unavailable/ambiguous.
- Requirement: The setting is enabled.
- Result: **Pass** when enabled; **Fail** when disabled; **Investigate** when setting evidence is unavailable or ambiguous.
- Not assessed: Frequency, whether an integrity check ran or succeeded, or recoverability.

## References

- [Agent maintenance](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_maintain.html)
- [backup health check](https://helpcenter.veeam.com/docs/vbr/userguide/backup_health_check.html)

## Remediation

1. Confirm the supported schedule and enable the setting if required by site policy.
2. Review Veeam's Agent maintenance and backup health check guidance; verify executions separately.

<!--- Results --->
%TestResult%
