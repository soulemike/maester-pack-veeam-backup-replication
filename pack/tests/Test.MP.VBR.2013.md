## What this checks

- Default scope: All API-visible supported backup jobs. Nonempty expected job IDs override discovery; Explicit mode requires declared IDs. Incomplete scope cannot produce a clean pass.

- Scope: Current supported backup health-check enablement setting.
- Observed setting: Enabled, disabled, or unavailable/ambiguous.
- Requirement: The setting is enabled.
- Result:
  - **Pass:** The setting is enabled.
  - **Fail:** The setting is disabled.
  - **Investigate:** Setting evidence is unavailable or ambiguous.
- Not assessed: Frequency, whether an integrity check ran or succeeded, or recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Supporting):** Health-check enablement is a prerequisite for backup maintenance and testing under PR.DS-11. This test does not establish that a check ran or passed. Source version: 2.0, final 2024-02-26.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Agent Maintenance](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_maintain.html)
- [Backup Health Check](https://helpcenter.veeam.com/docs/vbr/userguide/backup_health_check.html)

## Remediation

1. Confirm the supported schedule and enable the setting if required by site policy.
2. Review Veeam's Agent maintenance and backup health check guidance. Verify executions separately.

<!--- Results --->
%TestResult%
