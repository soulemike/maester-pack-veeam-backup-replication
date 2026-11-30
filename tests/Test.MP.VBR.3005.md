## What this checks

- Scope: Timestamp of the last successful configuration backup; assessment requires administrator-profile opt-in.
- Observed setting: Successful-backup timestamp and its age. Missing opt-in or unusable, future-dated, or invalid-offset timestamp evidence is **Investigate**.
- Requirement/default: A successful configuration backup is within the configured age limit; pack default is **48 hours** (not a Veeam requirement).
- Result: **Pass** when the timestamp is within the limit; **Fail** when the last successful backup is older; **Investigate** when opt-in or usable timestamp evidence is unavailable or invalid.
- Not assessed: Backup recoverability.

## References

- [configuration backup](https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html)
- [schedule](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html)

## Remediation

1. Diagnose the latest configuration-backup run and resolve errors or scheduling issues.
2. Review Veeam's configuration backup and schedule guidance, then verify a successful new run.

<!--- Results --->
%TestResult%
