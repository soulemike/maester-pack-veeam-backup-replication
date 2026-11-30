## What this checks

- Scope: Reported free capacity for expected repositories.
- Observed setting: Online/current state and meaningful free-space percentage/API-reported GB; known offline/outdated is **Fail** despite unknown other flags or capacity.
- Requirement/default: Each expected repository is online/current and meets both pack defaults: at least **15%** free and **20 API-reported GB** free. These are pack thresholds, not Veeam requirements or a growth forecast.
- Result: **Pass** when every expected repository is online/current and meets both thresholds; **Fail** for known offline/outdated state or known miss of either threshold; **Investigate** for missing inventory/evidence without known failure.
- Not assessed: Future growth, job execution, or recoverability.

## References

- [repository settings](https://helpcenter.veeam.com/docs/vbr/userguide/backup_repo_edit.html)

## Remediation

1. Confirm reported capacity and investigate repositories that are offline or below either threshold.
2. Plan approved capacity changes and review Veeam's repository settings; reassess after the change.

<!--- Results --->
%TestResult%
