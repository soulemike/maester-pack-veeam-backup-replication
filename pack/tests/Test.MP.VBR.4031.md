## What this checks

- Administrator-authorized, read-only `ViewAllApplications` on API 1.3-rev3: reported application ID, client ID, name, owner, roles, creation timestamp and optional secret creation/expiration timestamps. Applications do not receive Backup Administrator; administrator-only inventory retrieval requires a separate authorized user connection.
- The client ID is a nonsecret string, not necessarily a GUID. Secret *values*, passwords, tokens, descriptions and unrelated response fields are not retained. A missing `secretDetails` on an otherwise valid record means only **no configured secret known from the documented schema**. Invalid or duplicate identities stay as **Investigate** rows. More than 1,000 source records is a collection-limit error.
- **Investigate** always: reported metadata and an empty inventory do not attest actual application access or prove secret rotation.

## Why this matters

- Operational relevance: Application inventory and expiry metadata do not prove effective permissions, safe secret custody or complete identity governance.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [VBR REST API — Applications (1.3-rev3)](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Applications/index.html)

## Remediation

1. Use an authorized administrator profile and supported API revision to review the full application inventory.
2. Confirm owners, client IDs and roles against approved automation records; review expiration metadata and investigate malformed or duplicated records.
3. Rotate or revoke credentials through an approved operational procedure when independently warranted; this test never retrieves secret values.

<!--- Results --->
%TestResult%
