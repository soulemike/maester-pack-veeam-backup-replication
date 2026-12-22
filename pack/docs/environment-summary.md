# Environment Summary

[Download the interactive Azure lab sample](https://raw.githubusercontent.com/soulemike/maester-pack-veeam-backup-replication/main/samples/veeam-lab-sample.html), save it as an `.html` file, and open it in your browser. Use the VBR pack navigation to switch between **Environment Summary** and **Environment Topology**. The public sample retains the lab’s counts, relationships, and control outcomes; resource names and IDs were replaced and private finding details omitted.

Open **Environment Summary** under the VBR pack in the Maester HTML report. A
normal `Invoke-Maester -Pack VBR -SkipBuiltIn` run includes it. To collect only
the inventory, add `-TestId MP.VBR.0001`; to omit it, add
`-ExcludeTestId MP.VBR.0001`. When filtering for other tests by ID, include
`MP.VBR.0001` explicitly if you also want the summary. The inventory step is
recorded as **Skipped** for scoring because it evaluates no control.

Open **Environment Topology** for SVG views of backup and recovery relationships,
and infrastructure and integrations. Expand a relationship to see example source
and target IDs. Both tabs use the same snapshot. Diagram counts cover only the
displayed inventory rows, and arrows show explicit API references, not inferred
dependencies or network traffic. Targets that are not visible retain their IDs.

Generate HTML with `Invoke-VbrAssessment -OutputFolder ./reports` to have both
pages follow Maester’s selected light or dark theme, including when opened in a
new tab. This presentation adapter supports the pinned Maester 3.0.0 renderer.
Direct `Invoke-Maester` exports use Maester’s native attachment theming.

The snapshot uses the existing connection and registered read-only VBR REST
operations. It does not use assessment scope or policy to filter inventory. It
does not inspect the VBR host, query VMware or Hyper-V directly, start Veeam
operations, or elevate privileges. VBR determines visibility for each source.

| Area | Included facts, when exposed by the API |
| --- | --- |
| Server and licensing | Server ID, platform, build, patches, database version fields and license usage quantities |
| Infrastructure and storage | Managed servers, proxies, repositories and capacity, scale-out tier extent IDs, WAN accelerators and host references |
| Protection and recovery | Jobs and state/targets, configuration backup, backup chains, backup objects, restore points, replicas and sessions, with job, repository, backup and session IDs where available |
| Workload inventory | Agent protection groups, protected Linux computers, unstructured data sources and Entra ID tenants |
| Configuration and identity | Traffic rules, email notification flags, malware detection settings, users/groups, applications and role IDs when authorized |

Each count describes a single REST source. Sources may overlap; counts should
not be added to infer the number of unique assets. IDs are shown as returned,
even when the related record is not visible. Configured object counts and
backup-object records do not prove that all assets are protected. An empty list
is shown as **0**; denied, unsupported, incomplete, and capped collections do
not imply zero. Collections share a 45-second read budget and an 8-second
timeout per read. Complete counts are shown even when details are limited to the
first 100 returned rows per source. Array fields display up to 12 entries and
indicate when more are present.

The coverage target is the inventory side of [Veeam Health Check](https://github.com/VeeamHub/veeam-healthcheck),
not its recommendations or full collection footprint. This pack does not use
PowerShell Console cmdlets, registry reads, vendor internals, or log parsing.
It does not cover tape, Cloud Connect, SureBackup, CDP, plug-in-specific inventory,
host hardware and hotfix details, or Backup for Microsoft 365. It does not collect
per-task session details, browse hypervisors for assets never backed up, or
calculate trends or health scores. REST behavior for the new sources is
schema-verified and tested offline, not qualified against a live deployment.

Treat the HTML and any `-PassThru` attachments as private: even without token,
credential, or license key fields, they contain infrastructure names and IDs.
Maester omits HTML attachments from redacted HTML and omits their content from
JSON file exports. Use `-ExcludeTestId MP.VBR.0001` to avoid collecting this
extra inventory in the first place.
