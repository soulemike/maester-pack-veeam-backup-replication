# Compatibility

This community pack is not affiliated with or endorsed by Veeam Software. Compatibility here describes the pack's documented assessment scope; it is not a Veeam certification or a guarantee for every installation.

## Documented target

| Component | Documented target | Notes |
| --- | --- | --- |
| PowerShell | 7.4 or newer | Required by the setup instructions. |
| Maester | `3.0.0-rc83` | Install with `Install-PSResource Maester -Version '3.0.0-rc83' -Prerelease -Scope CurrentUser`. This is a prerelease. |
| VBR | 13.1; pack minimum-build baseline `13.1.2.57` | Recheck current Veeam patch guidance, edition features, and licensing before use. The baseline is a dated policy value, not a vendor support statement. |
| REST API | `1.3-rev2` | VBR 13.1 prefers HTTPS 443; 9419 remains backward compatible. Confirm the listener configured at the site. |

The pack has 19 native controls. Common-capability assessment can include VBR-managed agents, VMware, and Hyper-V without requiring a hypervisor connection. Supported schema examples do not mean every environment, feature, or workload has been live-qualified. Linux appliance REST service guidance is included, but appliance behavior has not been live-qualified by this documentation.

VBR 12, VBR 13.0, and VBR builds or configurations outside the documented target are not claimed as qualified. Do not infer compatibility from a successful connection alone.

## Explicit validation

| Configuration | Evidence |
| --- | --- |
| Windows VBR **13.1.2.57**, REST **1.3-rev2**, HTTPS **9419**, VBR-managed Windows Agent backups | Live connection and scoped assessment verified. This is a controlled lab, not production certification. |
| Maester **3.0.0-rc83** (module version 3.0.0), PowerShell **7.6.4** on the assessment host | Local pack installation, native execution, regression and report checks. |
| VMware, Hyper-V and Linux Agent job models | Synthetic capability/contract tests; not live workload validation. |
| Linux VBR appliance and REST on **443** | Vendor-documented setup; not live-validated here. |
| Inventory helper and the active 14-date default of 3007 | Local synthetic/native tests. The retained live report used an unconfigured 3007 policy; it does not validate the active daily window. |

Other versions may work but are not claimed as tested. No API-write support,
restore execution or full production readiness is implied.

## Not the target

This pack targets the VBR REST API. It does not target Veeam Backup Enterprise Manager (API port 9398), Veeam ONE (API port 1239), Veeam Backup for Microsoft 365, or standalone Veeam products for Azure, AWS, or Google Cloud. A standalone Veeam Agent cannot be assessed as a VBR-managed workload; Veeam Agents managed through VBR use the pack's VBR scope and available common checks.

## Installing from this repository

The pack is in the repository's `pack` subfolder. For a new project, use the documented source:

```powershell
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack@main' -Scope Project -IncludeRecent
```

`-IncludeRecent` opts in to a commit newer than the normal cooldown window. Review and accept risk prompts interactively; do not automatically accept high risk. The source identifies the repository's current `main` subfolder, not a fixed release or commit qualification. Existing projects should use `Install-MtPack` to update the source through the supported workflow; the old root-level manifest location has moved under `pack`. Do not edit a lock file by hand. If preserving an older pinned commit, verify the installed source and behavior before changing it.

See [setup](setup.md) for installation, identity, and connection steps and [troubleshooting](troubleshooting.md) for first-line checks.

## Veeam references

- [VBR installation settings](https://helpcenter.veeam.com/docs/vbr/userguide/install_vbr_settings.html?ver=13)
- [VBR services and components](https://helpcenter.veeam.com/docs/vbr/userguide/services_and_components.html?ver=13)
- [VBR ports](https://helpcenter.veeam.com/docs/vbr/userguide/used_ports.html?ver=13)
- [MFA](https://helpcenter.veeam.com/docs/vbr/userguide/mfa.html?ver=13)
- [Self-signed TLS certificates](https://helpcenter.veeam.com/docs/vbr/userguide/self_signed_tls.html?ver=13)
- [Internal CA certificates](https://helpcenter.veeam.com/docs/vbr/userguide/tls_internal_ca.html?ver=13)
- [VBR REST API server-time endpoint](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Service/index.html)
- [VBR 13.1 What's New: REST on 443](https://www.veeam.com/veeam_backup_13_1_whats_new_wn.pdf)
- [HMC maintenance tasks](https://helpcenter.veeam.com/docs/vbr/userguide/hmc_perform_maintenance_tasks.html?ver=13)
