## What this checks

- Status: **Info severity; Skipped on every platform**, including when Maester runs on the VBR server. This is a planned Windows-host validation placeholder, not an implemented check.
- Current state: Not assessed. No OS or VBR API calls, local group membership reads, or remote access are made; no Windows host is identified or bound to this result.
- Future evidence: A separately implemented OS collector would need host binding and an approved SID allowlist, then compare local Administrators membership against it. The built-in Administrators group is identified by SID `S-1-5-32-544`, not a localized display name. Nested group membership must also be resolved and reviewed.
- Required state: Compare effective membership with the site's approved allowlist only after such a collector exists. This page does not prescribe adding or removing administrators.
- Windows access requirement: Cannot be assessed today; the check neither requests nor verifies Windows access.
- Not assessed: Local Administrators membership, nested-group expansion, Windows security posture, or any VBR-reported analyzer result.

## Why this matters

- Operational relevance: No effective OS evidence is collected or assessed.

Planned framework relationships are not executed evidence and have no native Control mapping.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community practitioner reference, not a vendor standard or normative framework.

## Remediation

No remediation is prescribed by this unimplemented placeholder. Have the Windows identity owner define the approved SID allowlist and account for nested membership before a future host-bound assessment. Do not remove memberships based on this skipped result; **Skipped** is not compliance evidence.

<!--- Results --->
%TestResult%
