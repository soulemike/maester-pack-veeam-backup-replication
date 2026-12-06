## What this checks

- Scope:
  - Current configuration-backup encryption enablement.
  - Assessment requires authorized read access to configuration-backup settings.
- Observed setting: Encryption enabled, disabled, or unavailable/ambiguous.
- Requirement: Configuration-backup encryption is enabled.
- Result:
  - **Pass:** Configuration-backup encryption is enabled.
  - **Fail:** Configuration-backup encryption is disabled.
  - **Investigate:** Access is denied or setting evidence is unavailable or ambiguous.
- Not assessed: Encryption of historical backup files or backup recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Configuration-backup encryption supports the protection facet of PR.DS-11, but a current flag does not prove historical or in-transit protection. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9(8) (Partial):** Enabled configuration-backup encryption contributes configuration evidence toward CP-9(8). Approved cryptography, stored-data protection and key custody are not verified. Source version: Revision 5, control catalog Release 5.2.0.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Encrypted Configuration Backup](https://helpcenter.veeam.com/docs/vbr/userguide/config_backup_encrypted.html)

## Remediation

1. Confirm approved password/key custody and enable encryption if required by policy. Never place the password in logs.
2. Review Veeam's encrypted configuration backup guidance. Assess existing backup files separately.

<!--- Results --->
%TestResult%
