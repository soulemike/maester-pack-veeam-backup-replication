## What this checks

- Scope: Current configuration-backup enablement setting; assessment requires explicit administrator-profile opt-in.
- Observed setting: Enabled, disabled, or unavailable/ambiguous; absent administrator-profile opt-in is **Investigate**.
- Requirement: Configuration backup is enabled.
- Result: **Pass** when enabled; **Fail** when disabled; **Investigate** when opt-in or setting evidence is missing or ambiguous.
- Not assessed: Whether a backup ran or its data is recoverable.

## References

- [configuration backup](https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html)

## Remediation

1. Select an approved repository and enable configuration backup.
2. Consult Veeam's configuration backup guidance, then verify execution and recovery procedures separately.

<!--- Results --->
%TestResult%
