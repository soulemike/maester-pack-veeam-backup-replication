## What this checks

- Scope: Select application-bearing jobs via per-test `ExpectedJobIds`; `ClassifiedApplicationJobIds` records classification. Do not include bare OS jobs just to satisfy the control.
- Observed setting: Application-aware setting (enabled/disabled) and classification (configured/not configured), reported separately.
- Requirement: Each selected application-bearing job is explicitly classified and enabled.
- Result: **Pass** if classified and enabled; **Fail** for any known disabled setting, even if unclassified; **Investigate** if enabled but unclassified or family/setting is unknown.
- Not assessed: OS does not infer classification; execution/recovery is not proven. No hypervisor prerequisite; Agent VSS is applicable guidance, not comprehensive for all job families.

## References

- [Agent VSS](https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_vss_general.html)

## Remediation

1. Scope the test to expected application-bearing jobs and classify them; resolve unknown jobs before interpreting the result.
2. Verify applicable guest-processing prerequisites and review the applicable Veeam guidance. The Agent VSS reference is not comprehensive for every job family. Test application-consistent restore separately.

<!--- Results --->
%TestResult%
