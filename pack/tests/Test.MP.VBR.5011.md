## What this checks

- Status: **Info severity; Skipped on every platform**, including when Maester runs on the VBR server. This is a planned Windows-host validation placeholder, not an implemented check.
- Current state: Not assessed. No OS or VBR API calls, LSA configuration or runtime state reads, or remote access are made; no Windows host is identified or bound to this result.
- Future evidence: A separately implemented OS collector would need host binding and site policy, then verify whether Local Security Authority protection is actually running. A `RunAsPPL` configuration value alone is not runtime proof.
- Required state: Evaluate runtime protection against approved site policy only after that collector exists. This page does not instruct changing LSA settings.
- Windows access requirement: Cannot be assessed today; the check neither requests nor verifies Windows access.
- Not assessed: Runtime LSA protection, Windows security posture, or any VBR-reported analyzer result.

## Why this matters

- Operational relevance: No effective OS evidence is collected or assessed.

Planned framework relationships are not executed evidence and have no native Control mapping.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community practitioner reference, not a vendor standard or normative framework.

## Remediation

No remediation is prescribed by this unimplemented placeholder. If LSA protection is in scope, have the Windows security owner define the required runtime state and verify it with an authorized host-bound process; do not infer runtime protection from configuration alone or treat **Skipped** as evidence of compliance.

<!--- Results --->
%TestResult%
