## What this checks

- Scope: All findings returned by the VBR Security & Compliance Analyzer findings API. Source is **Veeam-reported — not OS-instance validated.** Assessment requires authorized read access to analyzer evidence, validated independently of serverInfo access.
- Collection: Three uncached reads bracket the findings request: `LastRun` before, `Findings`, then `LastRun` after. This detects some changes during collection, but findings contain no timestamp or run ID and cannot be associated with a particular run.
- Normalization and display: Preserve every returned check and its Veeam-reported status and name. Collapse only exact duplicates with the same canonical GUID, normalized name, status, and note. A conflicting duplicate ID is **Investigate**; do not choose one record. Same-name checks with different IDs remain separate. Invalid IDs, names, or statuses are **Investigate**, not assigned fabricated identifiers. Names are HTML-escaped and bounded to 512 characters; report tables show full IDs in 20-row tables. More than 1,000 raw findings is **Error**, not a truncated assessment.
- Sensitive data: Finding notes can contain sensitive content and are never displayed, hashed, measured, or partially exposed. Suppressed findings are identified by status only; review their details in the Veeam console.
- Result:
  - **Fail:** A known, unconflicted Veeam-reported violation is present and both bracket reads show the same source ID and `SecurityComplianceAnalyzer` type, with a stopped run and valid offset-aware times (`creationTime <= stoppedTime <= now`), result `Success` or `Warning`, and typed `IsCanceled = false`. This means Veeam reported a violation in the retrieved findings; it does not mean Windows was independently validated.
  - **Investigate:** Always used for an all-clear findings response because findings cannot be linked to a run. Also used when the findings list is missing or unusable, or when run context is incomplete, invalid, or changing. Incomplete, suppressed, unknown, and conflicting findings remain unresolved; a separate valid violation can still fail when the run context is qualified. A known run older than the 1003 site-policy age limit is context here, not a separate failure; 1003 applies that age policy.
  - **Error:** HTTP and transport failures (including not found), invalid JSON, or exceeding the raw findings cap remain collection errors, subject to the normal administrator-permission handling.
- Not assessed: Finding-to-run attribution, direct Windows validation, OS-instance identity, or full analyzer coverage. Reported group names may be localized or site-specific; no group-name-to-ID mapping is inferred.

## Why this matters

- Operational relevance: Aggregate Veeam-reported analyzer results are not independently verified Windows or benchmark evidence; they do not prove OS state or per-practice control equivalence.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam Security & Compliance Analyzer](https://helpcenter.veeam.com/docs/vbr/userguide/best_practices_analyzer.html?ver=13)
- [VBR 13 REST API — Security](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Security)
- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community practitioner reference, not a vendor standard or normative framework.

## Remediation

1. Review findings in the Veeam console, including details for suppressed findings, and validate them against the intended VBR configuration and site policy.
2. Investigate unstable run metadata, malformed or conflicting records, and incomplete collection. Use 1003 separately for the site-policy age assessment.
3. Treat the report as Veeam-reported evidence only; validate Windows state through an approved, host-bound assessment before making OS-security conclusions.

<!--- Results --->
%TestResult%
