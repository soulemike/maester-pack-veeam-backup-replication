## What this checks

- Default scope: All API-visible repository state records. Nonempty expected repository IDs override discovery; Explicit mode requires them. This is not a claim about repository types absent from that API response.

- Scope: Reported free capacity for expected repositories.
- Observed setting:
  - Online/current state and meaningful free-space percentage and API-reported GB.
  - A known offline or outdated state is **Fail**, despite unknown other flags or capacity.
- Requirement/default: Each expected repository is online/current and meets both pack defaults: at least **15%** free and **20 API-reported GB** free. These are pack thresholds, not Veeam requirements or a growth forecast.
- Result:
  - **Pass:** Every expected repository is online/current and meets both thresholds.
  - **Fail:** A repository is known to be offline or outdated, or is known to miss either threshold.
  - **Investigate:** Inventory or evidence is missing, with no known failure.
- Not assessed: Future growth, job execution, or recoverability.

## Why this matters

- Operational relevance: API-visible state records do not prove complete logical repository coverage; headroom does not establish business recovery objectives or independent copies.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Repository Settings](https://helpcenter.veeam.com/docs/vbr/userguide/backup_repo_edit.html)

## Remediation

1. Confirm reported capacity and investigate repositories that are offline or below either threshold.
2. Plan approved capacity changes and review Veeam's repository settings. Reassess after the change.

<!--- Results --->
%TestResult%
