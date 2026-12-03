## What this checks

- Status: **Info severity; Skipped on every platform**, including when Maester runs on the VBR server. This is a planned Windows-host validation placeholder, not an implemented check.
- Current state: Not assessed. No OS or VBR API calls, firewall profile or rule reads, or remote access are made; no Windows host is identified or bound to this result.
- Future evidence: A separately implemented OS collector would need host binding and site policy, then assess firewall profile state and applicable inbound-rule scope. An enabled profile alone would not prove network segmentation or the appropriateness of effective rules.
- Required state: Evaluate profiles and rule scope against approved site policy only after such a collector exists. This page does not direct enabling profiles or changing firewall rules.
- Windows access requirement: Cannot be assessed today; the check neither requests nor verifies Windows access.
- Not assessed: Windows Firewall profile state, inbound-rule effectiveness, network segmentation, or any VBR-reported analyzer result.

## Why this matters

- Operational relevance: No effective OS evidence is collected or assessed.

Planned framework relationships are not executed evidence and have no native Control mapping.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community practitioner reference, not a vendor standard or normative framework.

## Remediation

No remediation is prescribed by this unimplemented placeholder. If host firewall state is in scope, have the Windows and network owners define approved profiles and inbound scope for an authorized host-bound assessment. Do not disable a firewall to obtain a desired result; **Skipped** is not compliance evidence.

<!--- Results --->
%TestResult%
