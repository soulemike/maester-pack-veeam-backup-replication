# Environment Summary

[Download the interactive Azure lab sample](https://raw.githubusercontent.com/soulemike/maester-pack-veeam-backup-replication/main/samples/veeam-lab-sample.html), save it as an `.html` file, and open it in your browser. Use the VBR pack navigation to open **Environment Summary**, **Environment Topology**, or **Architecture Workshop**. The public sample retains counts, relationships, and control outcomes; names and IDs were replaced and private finding details omitted. The PQC check shows a sanitized explanation without the endpoint or certificate fingerprint. Drafts saved from the sample reopen only with that sample snapshot.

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

Generate HTML with `Invoke-VbrAssessment -OutputFolder ./reports` to have all
three inventory tabs follow Maester’s selected light or dark theme, including when opened in a
new tab. This presentation adapter supports the pinned Maester 3.0.0 renderer.
Direct `Invoke-Maester` exports use Maester’s native attachment theming.

## Architecture Workshop

Open **Architecture Workshop** under the VBR pack to start a what-if design
from the same API snapshot. The workshop was inspired by Vince’s Veeam
Architecture Challenge. It does not use the workshop’s example environment.

Use **Apply suggested site assignments** to group known primary jobs and backup
targets under **Main site**, and backup-copy jobs and targets under **Recovery
site**. Where the API provides explicit references, a proxy or managed host can
inherit an unambiguous role from the jobs or repositories it serves. Shared
resources and missing evidence stay unassigned. These groups describe intended
roles, not verified sites or proof that a copy is off-site. Existing assignments
are not overwritten.

If a repository is visible, **Try example proposal** places the first backup at
Main site and proposes three distinct Recovery site resources: an off-site
repository, an independently accessible encrypted VBR configuration backup,
and a compatible standalone standby VBR server. Choose **Recovery** to see the
configuration-restore and repository-access connections. This is a manual
disaster recovery design, not a clustered HA secondary or a second active
server running the same jobs. The configuration backup restores job definitions
and settings, not workload data. The example does not assert a protection gap
or overwrite an existing draft. See Veeam’s [configuration backup and restore
guidance](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config.html) and
[backup server migration guide](https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_migrate.html).
The inspector distinguishes configured proxy selection from execution evidence
and shows repository host references and reported storage types when available.

1. Add a planning site above the diagram. Resources start under **No planning
   site assigned**; the workshop does not infer sites from names or addresses.
   Select a card and use **Assign selected resource** in the inspector.
2. Select cards in the diagram to inspect resources or use them as connection
   endpoints. Drag cards within a site or use the arrow keys to arrange them.
   Use zoom, flow presets, or **Focus links** to simplify the view. Named
   connections are displayed in separate lanes below the resource overview so
   arrows do not obscure the cards. State records and explicit API reference
   names can supply labels when a primary inventory endpoint is unavailable;
   referenced-only targets remain marked as such.
3. Add proposed components and connections, mark planned retirements, and record
   assumptions in **Planning notes**.
4. Use **Review changes** to see named additions, site assignments, connections,
   and retirements, then switch to **Observed baseline** to compare. The suggested
   next steps are planning prompts, not Veeam configuration recommendations.
   Choose **Save plan** before navigating away, and **Open plan** in the same
   report to resume. The draft JSON does not include a copy of the baseline or
   deploy changes; treat it as private because it can contain names and notes.

The workshop does not collect additional evidence or validate a design. It uses
the first 100 inventory rows per source and up to 200 resources and 240 API
references in its diagram. Historical backups, restore points and session rows
remain on the evidence pages. Referenced-only resources are not observed assets.
Drafts may add up to 12 sites, 60 resources and 100 connections. Maester may
recreate an attachment when navigating between tabs, so unsaved plans can be lost.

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
calculate trends or health scores. The report and workshop were exercised in
the retained Windows VBR 13.2 lab using verified HTTPS and a password-authenticated
REST connection. This does not qualify all sources, roles, or workloads.

Treat the HTML and any `-PassThru` attachments as private: even without token,
credential, or license key fields, they contain infrastructure names and IDs.
Maester omits HTML attachments from redacted HTML and omits their content from
JSON file exports. Use `-ExcludeTestId MP.VBR.0001` to avoid collecting this
extra inventory in the first place.
