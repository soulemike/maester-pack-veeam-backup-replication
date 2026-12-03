## What this checks

- Scope: All API-visible qualified VMware/Hyper-V backup jobs when the preference is configured (VMware only for the legacy setting). Nonempty `VBR.ExpectedJobIds` narrow the scope; Explicit mode requires declared IDs. Discovery is bounded and disclosed.
- Opt in: Set `VBR.PreferredHypervisorAssignment` to `Tags` for both hypervisors. Its empty default falls back to legacy `VBR.PreferredVmwareAssignment=Tags` for **VMware only**; `Unconfigured` explicitly overrides the legacy value and investigates without collection.
- **Pass:** Each selected applicable job includes a recognized Tag (SCVMM Tag for Hyper-V) and no explicit VirtualMachine or VMware Template inclusion.
- **Fail:** A known applicable job has no Tag or explicitly includes a VM/template; known failures dominate unknown selectors.
- **Investigate:** Unknown/malformed/cross-platform selectors or unsupported types; Agent jobs and Hyper-V jobs selected under the legacy VMware-only opt-in cannot pass or be silently skipped.
- Not assessed: Resolved tag membership, exclusions' effective coverage, protected-asset completeness, backup execution or recoverability. Other recognized selectors are permitted alongside Tag without proving membership.

## Why this matters

- Operational relevance: Tag preference is local configuration, not an authoritative protected-asset inventory, effective tag-membership proof or certification of complete coverage.

Native Control references identify limited evidence contributions only, not full framework coverage, compliance or certification. Framework views cover only mapped tests; unassessed requirements remain outside that scope. See the pack's `docs/coverage.md`.

## References

- [VBR 13 REST API Jobs, revision 1.3-rev2](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs)
- [VMware backup job configuration](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_vms_vm.html)
- [Hyper-V backup job configuration and SCVMM tags](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_vms_hv.html)

## Remediation

1. Review applicable VMware and Hyper-V job inclusion selectors and approve a tag-selection preference for the selected jobs.
2. Replace explicit VM/template inclusions where appropriate, and independently validate effective tag membership and exclusions against an authoritative inventory.

<!--- Results --->
%TestResult%
