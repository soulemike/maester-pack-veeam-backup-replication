## What this checks

- Scope: The latest Veeam Security & Compliance Analyzer run metadata reported by VBR. Assessment requires authorized read access to analyzer metadata, validated independently of serverInfo access.
- Observed evidence: Source is **Veeam-reported — not OS-instance validated.** `LastRun` must provide a source ID, source type `SecurityComplianceAnalyzer`, creation and stopped timestamps, result, and typed cancellation state. Timestamps must include an explicit offset; the stopped time must not precede creation or be in the future.
- Requirement/default: The reported run is healthy and no older than `VBR.MaximumSecurityAnalyzerAgeHours` (default **48 hours**). This age limit is site policy, not a Veeam standard.
- Result:
  - **Pass:** Metadata describes a recent run with result `Success` and `IsCanceled = false`. This reports analyzer-run health only; it does not mean the run found no findings.
  - **Fail:** The reported run failed, was canceled, or is older than the configured age limit. A `Warning` follows `VBR.WarningHandling` (default **Investigate**; policy may select **Fail**).
  - **Investigate:** A recent run reports `Warning` under the default Investigate policy, the result is `None`, the run has not completed, or required metadata is absent, malformed, unrecognized, or temporally inconsistent. A stale run still fails even when its Warning policy is Investigate.
  - **Error:** An HTTP or transport request fails (including not found) or returns invalid JSON, subject to normal administrator-permission handling. An API error is not treated as “no analyzer run.”
- Collection: Reads reported metadata only; it does not start an analyzer scan.
- Not assessed: The analyzer's finding details, direct Windows configuration or runtime state, OS-instance identity, or remediation.

## Why this matters

- Operational relevance: Veeam-reported analyzer run health and age do not validate individual Windows settings, OS instance state or benchmark requirements.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam Security & Compliance Analyzer](https://helpcenter.veeam.com/docs/vbr/userguide/best_practices_analyzer.html?ver=13)
- [VBR 13 REST API — Security](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Security)
- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community practitioner reference, not a vendor standard or normative framework.

## Remediation

1. Review the reported run metadata and the approved site age policy. Investigate failed, canceled, stale, or indeterminate run state.
2. Review analyzer findings separately with an authorized VBR administrator. Do not interpret a healthy run as evidence that Windows settings are compliant.
3. Resolve API or response errors at the VBR endpoint; do not treat an unavailable endpoint as proof that no analyzer run exists.

<!--- Results --->
%TestResult%
