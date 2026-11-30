## What this checks

- Scope: Configured configuration-backup restore-point count; assessment requires administrator-profile opt-in.
- Observed setting: Configured point count; absent opt-in, missing evidence, or a non-integer/unknown value is **Investigate**.
- Requirement/default: At least **14 points** (pack default; not a Veeam requirement).
- Result: **Pass** at/above the selected baseline (default **14**); **Fail** below; **Investigate** for absent opt-in or missing, unknown, or non-integer count.
- Not assessed: Actual retained historical points, backup execution, or recoverability.

## References

- [configuration-backup schedule and retention](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html)

## Remediation

1. Confirm the site's required retention and repository capacity before changing the value.
2. Review Veeam's configuration-backup schedule and retention guidance.

<!--- Results --->
%TestResult%
