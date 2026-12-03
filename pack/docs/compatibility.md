# Compatibility

This community pack is not affiliated with or endorsed by Veeam Software. Compatibility here describes the pack's documented assessment scope; it is not a Veeam certification or a guarantee for every installation.

## Documented target

| Component | Documented target | Notes |
| --- | --- | --- |
| PowerShell | 7.4 or newer | Required by the setup instructions. |
| Maester | **3.0.0 GA validated; Maester 3+ required** | Getting started installs the latest stable module without a version pin. Use `-Version '3.0.0'` only to reproduce the validated engine; later versions are not automatically claimed as tested. |
| VBR | 13.1; pack minimum-build baseline `13.1.2.57` | Recheck current Veeam patch guidance, edition features, and licensing before use. The baseline is a dated policy value, not a vendor support statement. |
| REST API | `1.3-rev2` | VBR 13.1 prefers HTTPS 443; 9419 remains backward compatible. Confirm the listener configured at the site. |

The pack has 22 native controls. Common-capability assessment can include VBR-managed agents, VMware, and Hyper-V without requiring a direct hypervisor connection. The opt-in tag-preference check qualifies VMware vCenter tags and Hyper-V SCVMM tags from REST job selectors. Other platforms' tagging capabilities are not inferred to be exposed by this API. Supported schema examples do not mean every environment, feature, or workload has been live-qualified. Linux appliance REST service guidance is included, but appliance behavior has not been live-qualified by this documentation.

VBR 12, VBR 13.0, and VBR builds or configurations outside the documented target are not claimed as qualified. Do not infer compatibility from a successful connection alone.

## Explicit validation

| Configuration | Evidence |
| --- | --- |
| Maester **3.0.0 GA**, PowerShell **7.6.4** locally | Current expanded pack's 22-control qualification is local; default-all scope is separate from the retained explicitly scoped 21-control live run. |
| Maester **3.0.0 GA**, PowerShell **7.7.0**, Windows VBR **13.1.2.57**, REST **1.3-rev2**, HTTPS **9419** | Read-only retained-lab E2E completed **2026-12-01**. Both native reports executed all 21 controls and passed browser checks; eight diagnostic GETs returned 200. |
| Windows VBR **13.1.2.57**, REST **1.3-rev2**, HTTPS **9419**, VBR-managed Windows Agent backups | Live connection and scoped assessment verified. This is a controlled lab, not production certification. |
| Historical Maester **3.0.0-rc83** (module version 3.0.0), PowerShell **7.6.4** on the assessment host | Previous local installation, native execution, regression and report checks; not evidence for GA by itself. |
| VMware, Hyper-V and Linux Agent job models | Synthetic capability/contract tests; not live workload validation. |
| Linux VBR appliance and REST on **443** | Vendor-documented setup; not live-validated here. |
| Inventory helper and the active 14-date default of 3007 | Live GA run verified the approved job/repository/object IDs and their job associations. The 14-date check ran and **Failed** on retained history; it was not opted out or forced green. |
| Hypervisor tag preference (2014), service classes (2015), designated catch-all state (2016) | Local schema/evaluator/native tests, including configured findings. 2014/2015 were **Investigate / unconfigured** in the retained live GA run; Hyper-V tag support and 2016 were added afterward and have no live qualification. |

Other versions may work but are not claimed as tested. No API-write support,
restore execution or full production readiness is implied.

The stable Maester pin is **3.0.0**, from the
[official release](https://github.com/maester365/maester/releases/tag/3.0.0)
and [PowerShell Gallery](https://www.powershellgallery.com/packages/Maester/3.0.0).
The historical prerelease run is not reused as GA proof. VMware/Hyper-V tag-selection
semantics remain schema/synthetic-qualified; the retained Windows Agent lab cannot
validate effective VMware tag membership or catch-all asset coverage.

### Interpreting the live GA evidence

This retained run used **v0.3.0 with 21 controls**. It is immutable evidence, not
a claim that the subsequent 22-control pack, Hyper-V tag extension or automatic
scope ran live. That older run supplied explicit job/repository/object IDs;
the current default is automatic API-visible supported inventory.

The approved retained scope was **3 jobs, 3 repositories and 2 protected objects**,
not an inventory of every possible asset. The administrator run returned
**14 Passed, 4 Failed and 3 Investigate**; the separately retained ten-control
core qualifier passed **10/10**. The Backup Viewer run returned **8 Passed,
4 Failed and 9 Investigate**, with all approved inventory IDs visible. Six
administrator-only controls Investigated without making their privileged reads.
Neither run had Error, Skipped or NotRun outcomes.

The failures were **2013** (health-check enablement), **3006** (listed point
quantity), **3007** (14 complete UTC dates) and **4011** (application-aware
processing). **2011** Investigated because day retention is not point retention;
**2014/2015** Investigated because their opt-in policies were not asserted.
These are assessment outcomes, not test-harness failures or certification results.

That historical 4011 failure used the older mandatory application-aware rule.
The current 4011 is an **Info-severity advisory** that returns **Investigate** and
asks administrators to confirm applicability for workloads such as SQL Server
or Active Directory. The current 3002 assesses enabled jobs' latest backup
results. Neither change has been live-qualified by the retained run above.

No backups, restores, job changes, new VMs/disks, role grants or credential
fallback were initiated for this rerun. The approved certificate and retained
resources were preserved; both VMs were verified deallocated after the completed
test run. Private HTML/JSON and checksum/cleanup evidence are retained outside
the installable pack.

## Not the target

This pack targets the VBR REST API. It does not target Veeam Backup Enterprise Manager (API port 9398), Veeam ONE (API port 1239), Veeam Backup for Microsoft 365, or standalone Veeam products for Azure, AWS, or Google Cloud. A standalone Veeam Agent cannot be assessed as a VBR-managed workload; Veeam Agents managed through VBR use the pack's VBR scope and available common checks.

## Installing from this repository

The pack is in the repository's `pack` subfolder. For a new project, use the documented source:

```powershell
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack' -Scope Project
```

With no ref specified, Maester selects a stable release when available, otherwise
the default branch. This does not pin a previously validated commit. If cooldown
blocks installation, follow [install help](setup.md#pack-installation-and-cooldown);
`-IncludeRecent` is an explicit exception, not the normal command. Use `Install-MtPack`
to migrate old root-level sources to `/pack`, rather than editing lock files by hand.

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
