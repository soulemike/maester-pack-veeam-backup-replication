## What this checks

- Scope:
  - Configured configuration-backup restore-point count.
  - Assessment requires authorized read access to configuration-backup settings.
- Observed setting:
  - Configured point count.
  - Denied access, missing evidence, or a non-integer/unknown value is **Investigate**.
- Requirement/default: At least **14 points** (pack default, not a Veeam requirement).
- Result:
  - **Pass:** The count meets or exceeds the selected baseline (default **14**).
  - **Fail:** The count is below the selected baseline.
  - **Investigate:** Access is denied, or the count is missing, unknown, or non-integer.
- Not assessed: Actual retained historical points, backup execution, or recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Retaining configuration versions supports maintained recovery choices under PR.DS-11; the configured number is not actual retained inventory. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** Configuration-backup retention contributes to the backup arrangements considered by CP-9; approved retention requirements and usable backups remain unverified. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 800-209 — Section 4.2: Data Protection (Partial):** Configured retention supports data-protection planning, but does not establish independent copies or sufficient recovery history. Source version: Final, October 2020; not the 2026 Revision 1 draft.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Configuration Backup Schedule and Retention](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html)

## Remediation

1. Confirm the site's required retention and repository capacity before changing the value.
2. Review Veeam's configuration-backup schedule and retention guidance.

<!--- Results --->
%TestResult%
