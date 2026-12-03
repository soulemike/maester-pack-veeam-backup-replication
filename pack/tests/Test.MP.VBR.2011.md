## What this checks

- Scope:
  - Point-count retention for all API-visible supported backup jobs by default. Nonempty expected job IDs override discovery; Explicit mode requires them. Other retention units remain not comparable.
  - In v13, point-based retention is deprecated for new jobs; existing point-based jobs continue after upgrade. This is a legacy-policy check, not a requirement to change new day-based jobs to points.
- Observed setting:
  - Configured retention unit and value.
  - A known day-based value is explicitly labelled as not comparable to the required restore-point-count mode.
- Requirement/default: At least `VBR.MinimumRestorePoints` (default **14 points**).
- Result:
  - **Pass:** Point-count retention meets or exceeds the point baseline.
  - **Fail:** Point-count retention is below the point baseline.
  - **Investigate:** Evidence is incomplete, or the known unit is day-based. Assess each applicable unit with its own control. Equal numbers in different units are not equivalent. Never convert days to points.
- Not assessed: Execution success or recoverability.
  - This checks configured point retention, not currently listed inventory. Use 3006 for listed point quantity and 3007 for explicitly required complete UTC dates. Fourteen retention days need not contain fourteen points.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Point-count retention supports maintained recovery choices under PR.DS-11, but a configured count is not a count of currently listed points. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** The configured restore-point quantity contributes to CP-9 backup arrangements. Days cannot be substituted for point quantity without an explicit cadence policy. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 800-209 — Section 4.2: Data Protection (Partial):** Configured point retention is a data-protection setting; actual listed quantities and daily coverage are evaluated separately by 3006 and 3007. Source version: Final, October 2020; not the 2026 Revision 1 draft.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Agent Policy Target](https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html)
- [V13 Short-Term Retention Policy](https://helpcenter.veeam.com/docs/vbr/userguide/retention_policy.html)
- [V13 Upgrade Checklist](https://helpcenter.veeam.com/docs/vbr/userguide/upgrade_vbr_byb.html)
- [Agent Short-Term Retention Policy](https://helpcenter.veeam.com/docs/vbr/userguide/agents_retention.html)

## Remediation

1. Confirm the applicable policy mode and approved retention count. Do not convert days to points.
2. Review Veeam's Agent policy target guidance and document any site-specific alternative.

<!--- Results --->
%TestResult%
