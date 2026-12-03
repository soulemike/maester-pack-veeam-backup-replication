## What this checks

- Status: **Info severity; Skipped on every platform**, including when Maester runs on the VBR server. This is a planned Windows-host validation placeholder, not an implemented check.
- Current state: Not assessed. No OS or VBR API calls, Defender status or exclusion reads, or remote access are made; no Windows host is identified or bound to this result.
- Future evidence: A separately implemented OS collector would need host binding and site policy, then assess Defender protection state and exclusions, including an approved alternate antimalware product where applicable. Exclusions require review; a configured status alone would not establish effective coverage.
- Required state: Determine approved protection and exception requirements through site policy only after such a collector exists. This page does not direct enabling Defender or removing exclusions.
- Windows access requirement: Cannot be assessed today; the check neither requests nor verifies Windows access.
- Not assessed: Defender runtime state, approved alternate-product coverage, exclusions, Windows security posture, or any VBR-reported analyzer result.

## Why this matters

- Operational relevance: No effective OS evidence is collected or assessed.

Planned framework relationships are not executed evidence and have no native Control mapping.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community practitioner reference, not a vendor standard or normative framework.

## Remediation

No remediation is prescribed by this unimplemented placeholder. Have the Windows security owner define accepted antimalware alternatives and exclusion review policy before a future host-bound assessment. Do not make blanket changes to Defender or exclusions; **Skipped** is not compliance evidence.

<!--- Results --->
%TestResult%
