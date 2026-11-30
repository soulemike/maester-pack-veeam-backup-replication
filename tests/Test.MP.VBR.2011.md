## What this checks

- Scope: Point-count retention for explicitly expected jobs where that policy mode applies; applicability depends on Agent policy mode.
- Observed setting: Configured retention unit and value. A known day-based value is explicitly labelled as not comparable to the required restore-point-count mode.
- Requirement/default: At least `VBR.MinimumRestorePoints` (default **14 points**).
- Result: **Pass** at/above the point baseline; **Fail** below; **Investigate** for incomplete evidence or known day-based unit. Assess the applicable unit with its control; equal numbers in different units are not equivalent. Never convert days to points.
- Not assessed: Execution success or recoverability.

## References

- [Agent policy target](https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html)

## Remediation

1. Confirm the applicable policy mode and approved retention count; do not convert days to points.
2. Review Veeam's Agent policy target guidance and document any site-specific alternative.

<!--- Results --->
%TestResult%
