# Compatibility

This community pack is not affiliated with or endorsed by Veeam Software. Compatibility here describes the pack's documented assessment scope; it is not a Veeam certification or a guarantee for every installation.

## Documented target

| Component | Documented target | Notes |
| --- | --- | --- |
| PowerShell | 7.4 or newer | Required by the setup instructions. |
| Maester | **3.0.0 GA validated; Maester 3+ required** | Getting started installs the latest stable module without a version pin. Use `-Version '3.0.0'` only to reproduce the validated engine; later versions are not automatically claimed as tested. |
| VBR | 13.1 minimum build `13.1.2.57`; 13.2 minimum build `13.2.0.193` | `VBR.MinimumServerBuild` applies as well. Recheck current Veeam patch guidance, edition features, and licensing before use; these dated pack floors are not vendor support statements. |
| REST API | Password: `1.3-rev2` default; Application: `1.3-rev3` default | Application authentication requires VBR 13.2.0.193 or newer. VBR 13.1 prefers HTTPS 443; 9419 remains backward compatible. Confirm the listener configured at the site. |

The pack documents **35 controls**: 28 active VBR API/TLS/provenance checks and seven Windows-host validation placeholders that always return **Skipped**. The placeholders collect no OS or API evidence on any platform and are not Windows-host qualification. Active checks include Veeam-reported Security & Compliance Analyzer metadata and findings; these are not direct validation of Windows settings. Common-capability assessment can include VBR-managed agents, VMware, and Hyper-V without requiring a direct hypervisor connection. The opt-in tag-preference check qualifies VMware vCenter tags and Hyper-V SCVMM tags from REST job selectors. Other platforms' tagging capabilities are not inferred to be exposed by this API. Supported schema examples do not mean every environment, feature, or workload has been live-qualified. Linux appliance REST service guidance is included, but appliance behavior has not been live-qualified by this documentation.

The separate, unscored inventory step `MP.VBR.0001` produces the three
[environment report tabs](environment-summary.md). Maester 3.0.0 is the validated
renderer for the wrapper’s theme adapter. The retained Windows VBR 13.2 lab
exercised report collection and browser rendering; the workshop is not a live
deployment or recovery test.

Native framework references are limited evidence metadata: the 15 mapped controls describe supporting evidence for selected facets, not full-framework coverage or compliance. The seven host placeholders have planned relationships only; they are not `NativeControl` mappings. Planned framework references include NIST SP 800-53 CM-6, SC-7, SI-3, and AC-6, and an unassessed CSF PR.PS-01 gap; these are not compliance claims. The two analyzer controls have no direct native-control mapping. Existing restore, copy, and isolation gaps remain unassessed.

VBR 12, VBR 13.0, and VBR builds or configurations outside the documented target are not claimed as qualified. Do not infer compatibility from a successful connection alone.

The 13.2 application-authentication path and the new 4030–4032 review checks were
**live-qualified in the retained Windows Agent lab on 2026-12-05**, not across
all workloads or production configurations. Local validation passed 490 Pester
tests, 88 Python tests and 88 native scenarios. The approved, checksum-verified
13.2 setup installed prerequisites and required a reboot; its explicitly approved
continuation then succeeded. The controller verified the installed VBR binary at
13.2.0.193, and a rev3 administrator connection verified the unchanged installation
ID against the approved value before temporary application creation. Both runs used
the unchanged approved HTTPS certificate. Application credentials require VBR
13.2.0.193 and REST 1.3-rev3. The 4030 user and 4031 registered-application
checks use administrator-gated `GET` endpoints at REST 1.3-rev2 and 1.3-rev3,
respectively. They always return Info-severity Investigate findings and do not
make compliance or operating-system account-state claims.

### VBR 13.2 user and application qualification

Both original native Maester 3.0.0 HTML/JSON reports executed all 34 controls with
PowerShell 7.7.0, VBR 13.2.0.193 and verified HTTPS on port 9419. Their original
HTML/JSON equivalence and checksums were verified, and browser checks covered all
34 controls in both reports.

| Connection | Passed | Failed | Investigate | Skipped | Errors |
| --- | ---: | ---: | ---: | ---: | ---: |
| Password, ComprehensiveAdministrator, REST 1.3-rev3 | 13 | 5 | 8 | 8 | 0 |
| Application, OperationalReader / Backup Viewer, REST 1.3-rev3 | 7 | 4 | 15 | 8 | 0 |

- Application login used URL-encoded HTTP Basic client credentials and received
  an access token without a refresh token. A rev2 jobs GET with that token and the
  application-authenticated native assessment succeeded. Existing resource GETs
  retain their cataloged revision; application inventory uses rev3.
- The administrator run collected users/groups and registered applications.
  Those Info-severity reviews remained Investigate. The application run also
  reported Investigate for administrator-only inventory, without issuing those
  requests; application credentials cannot receive built-in Backup Administrator.
- All three assessed jobs used day-based retention (14, 14 and 28 days): 2010
  Passed and 2011 Skipped. The eighth skip is 2011, in addition to the seven
  unconditional Windows-host placeholders. Restore-point-mode failures were
  tested synthetically; no lab job was changed to create that scenario.
- Current connection summaries identify host and port, authentication method,
  discovered role assignments or an assumed reader, revision and TLS rather than
  displaying a profile or only a GUID. Historical reports retain their original
  presentation. The installation
  GUID remains private cache identity; reader runs do not infer an unavailable GUID.
- The single temporary Backup Viewer application had a 60-minute secret and was
  deleted afterward, with absence verified. Secret scans passed; task keys and
  ingress were removed, and both retained VMs were verified deallocated.

These are point-in-time Veeam-reported findings, not OS-instance validation,
verified recovery, complete inventory coverage or certification. The application
report has less administrator-only evidence; fewer failures do not imply stronger
security. The temporary app appears in the administrator inventory because it
existed when that evidence was collected; it is not a retained application.

## Explicit validation

| Configuration | Evidence |
| --- | --- |
| Maester **3.0.0 GA**, PowerShell **7.6.4** locally | An earlier expanded-pack 22-control qualification is local; default-all scope is separate from the retained explicitly scoped 21-control live run. It does not qualify subsequently added controls or the Windows-host placeholders. |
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

The retained live results below are from the older, explicitly scoped 21-control
run. They do not qualify the current expanded scope, the analyzer and identity checks, or any
Windows-host state. The seven Windows-host placeholders remain **Skipped** and
must not be counted as passed or compliant.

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

## Historical API Analyzer qualification — 2026-12-03

The then-current 31-control pack ran through native Maester **3.0.0**, PowerShell
**7.7.0**, Windows VBR **13.1.2.57** and REST **1.3-rev2** in the retained lab.
The administrator report contains **12 Passed, 7 Failed, 5 Investigate and
7 Skipped**, with no Error outcomes. All seven Windows-host placeholders stayed
Skipped, even though assessment tooling used SSH on the VBR server.

1003 observed an older, completed analyzer run with `Warning` and failed the
48-hour site-age policy. 4020 observed **38** Veeam-reported findings and reported
violations. Neither result validates the Windows OS instance or proves the
findings belong to the last-run session. No analyzer, backup or restore command
was initiated by the assessment.

The original HTML and JSON checksums were verified and all 31 findings were
browser-checked. Task-added SSH access and keys were cleaned up, VBR was returned
to deallocated, and the Agent stayed deallocated. This is controlled lab evidence,
not production certification or additional role/edition qualification.

## Automatic connection access validation

The automatic connection flow has local synthetic HTTP, unit and native-report
coverage and the retained Windows 13.2 administrator qualification below.
The original administrator and application-authenticated 13.2 reports remain
unchanged historical evidence from the explicit-profile connector; they do not
qualify automatic application-role discovery or the assumed-reader fallback.

VBR REST 1.3-rev3 documents role assignments for administrator-visible users,
groups and applications, but no current-effective-role introspection endpoint.
The connector now uses the same users/application role inventories as 4030/4031
at connection and renewal. A unique matching identity supplies directly assigned
roles; a denied/unavailable inventory explicitly assumes reader credentials.
Group inheritance and effective roles remain unverified. Application self-inventory
normally requires permissions applications cannot receive; its successful matching
path is synthetic-qualified, not live-qualified. ServerInfo provides identity/build,
not role classification. Discovery success or denial is not extrapolated to all endpoints: automatic
assessment attempts independently authorized administrator evidence GETs,
including analyzer reads for Security Administrator identities. Explicit reader
restriction remains available. No token-claim or inherited-group inference is
made, and no role is granted.

### Inventory-based Auto connection qualification — 2026-12-06

Current code at **`2ac4e15`** ran all **34 controls** through native Maester
**3.0.0** against retained Windows VBR **13.2.0.193**, with password authentication,
the **Auto** connection mode and selected REST revision **1.3-rev3**. This is a
current-code qualification, not a rerun of the 22-control `v0.6` tag.
The later profile-free connection presentation is covered by offline/native and
browser tests; the preserved live reports retain their original connection format.

The report contains **13 Passed, 5 Failed, 8 Investigate and 8 Skipped**, with
**zero Errors**. All seven Windows-host placeholders remained Skipped. Job
retention check 2010 passed; migration check 2011 skipped because the complete
assessed job set used day-based retention. The informational identity reviews
remained Investigate rather than asserting compliance.

Connection-time users inventory produced a unique direct **Backup Administrator**
role assignment. The controller verified Auto inventory access before and after
assessment, the unchanged installation ID, and the presented HTTPS certificate
against the approved pin. Effective group-inherited roles remain unverified.
Automatic reader fallback and application self-inventory still have synthetic
coverage only; this run used neither a reader credential nor an application.

The HTML/JSON exports were checksum- and equivalence-verified, scanned for the
assessment credential, and browser-checked across all 34 controls. A first run
completed the tests but was not qualified because an async completion value made
the receipt's certificate-hash field an array. That evidence was preserved; the
scalar-output fix and its regression test preceded the successful clean rerun.

Only the retained VBR VM was started; the Agent stayed deallocated. Both VMs were
independently verified deallocated afterward, with task-owned SSH/key/firewall/NSG
cleanup verified and no pending installer activity. No new VMs/disks, role grants,
application creation, credential resets, or assessment-issued backup, restore or
analyzer-start commands were used. The API inventory is Veeam-reported, not direct
hypervisor membership, Windows-security validation or production certification.

## PQC endpoint readiness qualification

4033 is a new, strict observed-connection check with local unit, parser and native
report coverage only. The earlier 34-control live reports remain unchanged and
do not qualify this new control. No new live PQC handshake has been performed.

The collector needs the operating system's TLS provider to negotiate an accepted
ML-KEM group and authenticate PQC certificate keys/signatures. An older or
restricted provider can prevent collection even when a server is capable. Such
missing evidence Fails this control with an assessor-capability explanation; it
must not be labelled proof that the server is classical. A Pass covers one
observed connection and the platform-validated certificate path, not every DNS
backend, classical fallback refusal, stored-backup encryption or FIPS certification.
Revocation follows the environment's TLS policy and is not independently verified.
See [PQC readiness](pqc-readiness.md) for accepted algorithms and evidence limits.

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
- [VBR REST API — OAuth login, 1.3-rev3](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Login/index.html)
- [VBR REST API — Applications, 1.3-rev3](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Applications/index.html)
- [VBR REST API — Users and Roles, 1.3-rev3](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Users-and-Roles/index.html)
- [VBR REST API — API version overview](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/SectionOverview/index.html)
- [Veeam KB4738](https://www.veeam.com/kb4738)
- [Veeam KB2053](https://www.veeam.com/kb2053)
- [VBR 13.1 What's New: REST on 443](https://www.veeam.com/veeam_backup_13_1_whats_new_wn.pdf)
- [HMC maintenance tasks](https://helpcenter.veeam.com/docs/vbr/userguide/hmc_perform_maintenance_tasks.html?ver=13)
- [Security & Compliance Analyzer](https://helpcenter.veeam.com/docs/vbr/userguide/best_practices_analyzer.html?ver=13)
- [VBR 13 REST API — Security](https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Security)
- [Veeam Backup & Replication v13 hardening: practitioner baseline](https://community.veeam.com/blogs-and-podcasts-57/hardening-veeam-backup-replication-v13-a-practical-windows-server-security-baseline-for-a-smaller-windows-focused-environment-13844) — community reference, not a vendor standard or normative framework.
