## What this checks

- Scope: Day-based retention for explicitly expected managed backup jobs; applicability depends on Agent policy mode.
- Observed setting: Configured retention unit and value. Point-count retention or an unknown mode is **Investigate**; points are never converted to days.
- Requirement/default: At least `VBR.MinimumRetentionDays` (default **14 days**).
- Result: **Pass** at/above the day baseline; **Fail** below; **Investigate** for incomplete evidence or known point-count unit. Assess the applicable unit with its control; equal numbers in different units are not equivalent.
- Not assessed: Execution success or recoverability.

## References

- [Agent policy target](https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html)

## Remediation

1. Confirm the applicable job/policy mode and the site's approved retention duration.
2. Review Veeam's Agent policy target guidance. Do not interpret point counts as an equivalent number of days.

<!--- Results --->
%TestResult%
