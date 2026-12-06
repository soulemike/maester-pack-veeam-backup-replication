## What this checks

- Displays only whitelisted, connector-recorded provenance for the **current run**: endpoint/server identity, principal, authentication method, API revision, times, transport security and connection-time identity discovery. Profile and internal access-mode labels are not displayed. A unique users/application inventory match supplies directly assigned roles; denied or unavailable discovery is explicitly **assumed reader**, not verified Backup Viewer. Automatic-discovery and administrator-read restriction flags describe collection behavior, not assigned roles. This test sends no additional REST request and does not decode JWTs.
- Missing or malformed metadata is shown as unknown. URI credentials, query strings, token values, passwords and raw connection objects are not copied into findings.
- **Investigate** always: connector records do not establish server-side authentication policy or the actual privileges of a principal. Prefer application authentication for reader automation. A password-authenticated administrator can legitimately perform administrator-only user/application inventory reads; application identities cannot receive Backup Administrator.

## Why this matters

- Operational relevance: A connector authentication method is operational provenance, not independent identity verification or full security compliance; administrator-only inventory requires a separate authorized user connection.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [VBR REST API — Login (1.3-rev3)](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Login/index.html)

## Remediation

1. Compare the recorded endpoint, authentication method, collection restriction flags and directly assigned roles or reader assumption to the approved connector configuration. Resolve ambiguous identity matches and inherited group roles separately.
2. Investigate unknown provenance or unverified transport; use a verified TLS connection where possible.
3. Review token lifetime and credential handling through approved operational records rather than inferring policy from this one run.

<!--- Results --->
%TestResult%
