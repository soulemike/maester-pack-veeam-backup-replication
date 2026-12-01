## What this checks

- Scope: Only explicitly expected VMware vSphere backup jobs. Choose VMware job IDs in `VBR.ExpectedJobIds` for this check.
- Opt in: Set `VBR.PreferredVmwareAssignment` to `Tags`; the default `Unconfigured` is **Investigate** without API collection.
- **Pass:** Each selected VMware job includes a recognized Tag and no explicit VirtualMachine or Template selector.
- **Fail:** A known VMware job has no Tag, or explicitly includes a VM or template; a known failure takes precedence over unresolved selectors.
- **Investigate:** Unknown/malformed selectors or unsupported job types; selected Agent or Hyper-V jobs are explicitly not applicable and do not pass or get silently skipped.
- Not assessed: Resolved tag membership, exclusions' effective coverage, protected-asset completeness, backup execution or recoverability. Container inclusions are allowed alongside Tag, but do not prove membership.

## Why this matters

- Operational relevance: Tag preference is local configuration, not an authoritative protected-asset inventory, effective tag-membership proof or certification of complete coverage.

Framework alignment is supporting evidence only, not compliance. See the pack's `docs/coverage.md`; no benchmark verdict is inferred.

## References

- [VBR 13 REST API Jobs, revision 1.3-rev2](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs)
- [VMware backup job configuration](https://helpcenter.veeam.com/docs/vbr/userguide/backup_job_vms_vm.html)

## Remediation

1. Review applicable VMware job inclusion selectors and approve a tag-selection preference for the selected jobs.
2. Replace explicit VM/template inclusions where appropriate, and independently validate effective tag membership and exclusions against an authoritative inventory.

<!--- Results --->
%TestResult%
