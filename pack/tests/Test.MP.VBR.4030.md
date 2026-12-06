## What this checks

- Administrator-authorized, read-only `ViewAllUsers` inventory: VBR internal/external users and groups, their reported roles, service-account flag and MFA flag. The endpoint requires administrator privileges; a blocked request is **Investigate**, not an empty inventory.
- Normalized rows remain visible when fields cannot be verified. Collection-integrity failures, including absent or duplicate IDs, can prevent the inventory from being collected. Fields are whitelisted and bounded; descriptions, notes, credentials and unrelated properties are not retained. More than 1,000 records causes a collection-limit error rather than truncation.
- **Investigate** always: inventory is evidence for human review, not a definitive access or MFA compliance decision. No OS-account enablement is inferred; the documented user record does not provide `accountEnabled`.

## Why this matters

- Operational relevance: Identity inventory is not an effective-access attestation or underlying OS-account validation; approved access policy remains external.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [VBR REST API — Users and Roles (1.3-rev2)](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Users-and-Roles/index.html)

## Remediation

1. Use an approved administrator profile to retrieve the complete user inventory.
2. Verify every reported principal, group, role, service flag and MFA setting against the approved access register; investigate missing or duplicate IDs separately.
3. Validate OS and directory identities with separately authorized host/directory evidence before drawing conclusions about account enablement.

<!--- Results --->
%TestResult%
