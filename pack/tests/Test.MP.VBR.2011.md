## What this checks

- Scope:
  - Legacy point-based retention mode for all API-visible supported backup jobs by default. Nonempty expected job IDs override discovery; Explicit mode requires them.
  - This is a site migration-policy check, not a claim that Veeam requires existing point-based jobs to stop working. Veeam v13 deprecates point-based retention for new jobs; existing point-based jobs may continue after upgrade.
- Observed setting:
  - Retention mode is detected independently of the configured quantity.
  - `VBR.MinimumRestorePoints` is retained for backward compatibility but does not affect this check. 3006 checks actual listed point quantity, and 3007 checks UTC-date coverage; neither control's behavior is changed here.
- Result:
  - **Skipped:** The complete, nonempty assessed supported-job set has known day-based retention modes. This is a native skip, not a pass; an empty scope never skips.
  - **Fail:** Any assessed job has a known `RestorePoints` mode, regardless of its quantity. Mixed known day- and point-based modes fail and retain per-job evidence. Follow an approved site upgrade or migration to day-based jobs.
  - **Investigate:** Scope is empty, incomplete or unknown, or any assessed job's mode is unknown. Mixed known-day and unknown modes investigate. Known day-based mode can be classified independently of quantity, so an unknown quantity may skip 2011 even while 2010 investigates it.
  - Days and points are not interchangeable; never convert between them.
- Not assessed: Execution success or recoverability.
  - This checks retention mode, not configured point quantity or currently listed inventory. Use 3006 for listed point quantity and 3007 for explicitly required complete UTC dates. Fourteen retention days need not contain fourteen points.

## Why this matters

- **NIST Cybersecurity Framework — PR.DS-11 (Partial):** Reviewing legacy retention modes supports backup maintenance under PR.DS-11; migration to day-based retention is pack policy, not a CSF mandate or proof of retained history. Source version: 2.0, final 2024-02-26.
- **NIST SP 800-53 — CP-9 (Partial):** Retention-mode evidence can inform CP-9 backup arrangements, but CP-9 does not mandate the pack's day-based migration policy. Actual retained data and recovery objectives remain unverified. Source version: Revision 5, control catalog Release 5.2.0.
- **NIST SP 800-209 — Section 4.2: Data Protection (Partial):** Review of configured retention mode contributes to the Data Protection topic. Migration is pack policy; listed quantities and daily coverage are evaluated separately by 3006 and 3007. Source version: Final, October 2020; not the 2026 Revision 1 draft.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Agent Policy Target](https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html)
- [V13 Short-Term Retention Policy](https://helpcenter.veeam.com/docs/vbr/userguide/retention_policy.html)
- [V13 Upgrade Checklist](https://helpcenter.veeam.com/docs/vbr/userguide/upgrade_vbr_byb.html)
- [Agent Short-Term Retention Policy](https://helpcenter.veeam.com/docs/vbr/userguide/agents_retention.html)

## Remediation

1. Review any known `RestorePoints` mode under the site's approved migration policy; where approved, upgrade or migrate the job to day-based retention. This policy does not assert that Veeam requires existing jobs to stop working, and assessment itself does not change VBR configuration.
2. Resolve unknown mode or incomplete scope evidence before relying on the result. Do not convert days to points.
3. Review Veeam's Agent policy target guidance and document any site-specific alternative.

<!--- Results --->
%TestResult%
