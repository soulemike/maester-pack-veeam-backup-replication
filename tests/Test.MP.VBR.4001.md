## What this checks

- Scope: Current configuration-backup encryption enablement; assessment requires administrator-profile opt-in.
- Observed setting: Encryption enabled, disabled, or unavailable/ambiguous.
- Requirement: Configuration-backup encryption is enabled.
- Result: **Pass** when enabled; **Fail** when disabled; **Investigate** when opt-in or setting evidence is unavailable or ambiguous.
- Not assessed: Encryption of historical backup files or backup recoverability.

## References

- [encrypted configuration backup](https://helpcenter.veeam.com/docs/vbr/userguide/config_backup_encrypted.html)

## Remediation

1. Confirm approved password/key custody and enable encryption if required by policy. Never place the password in logs.
2. Review Veeam's encrypted configuration backup guidance; assess existing backup files separately.

<!--- Results --->
%TestResult%
