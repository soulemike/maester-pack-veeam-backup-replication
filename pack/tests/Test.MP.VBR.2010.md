## What this checks

- Scope:
  - Day-based retention for all API-visible supported backup jobs by default; nonempty expected job IDs override discovery, and Explicit mode requires them.
  - Applicability depends on Agent policy mode.
- Observed setting:
  - Configured retention mode and, for day-based retention, its value.
  - A verified `RestorePoints` mode is **Fail** regardless of its quantity, including when quantity evidence is missing. An unknown mode or unverified day quantity is **Investigate**. Point counts are never converted to days.
- Requirement/default: At least `VBR.MinimumRetentionDays` (default **14 days**).
- Result:
  - **Pass:** Day-based retention meets or exceeds the day baseline.
  - **Fail:** Day-based retention is below the day baseline.
  - **Fail:** The verified mode is point-count, independent of quantity. Review an approved site migration or upgrade to day-based retention.
  - **Investigate:** The mode is unknown, or day-based quantity evidence is incomplete or unverified. Equal numbers in different units are not equivalent.
- Not assessed: Execution success or recoverability.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Day-based retention supports maintained backup history under PR.DS-11; policy settings alone do not prove the history exists. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** Configured retention is one input to CP-9 backup arrangements; it is not an organization-approved retention or recovery objective. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 800-209 — Section 4.2: Data Protection (Partial):** Retention settings contribute to the Data Protection topic, without establishing actual inventory, media diversity or recoverability. Source version: Final, October 2020; not the 2026 Revision 1 draft.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Agent Policy Target](https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html)

## Remediation

1. Confirm the applicable job/policy mode and the site's approved day-based retention duration.
2. For verified point-count retention, follow the site's approved upgrade or migration process to day-based retention. This is pack/site policy, not a claim that Veeam requires existing jobs to stop working; do not change VBR configuration as part of assessment.
3. Review Veeam's Agent policy target guidance. Do not interpret point counts as an equivalent number of days.

<!--- Results --->
%TestResult%
