# v0.8.0 — release notes draft

## Highlights

- **Environment Summary:** a read-only snapshot of API-visible inventory, with
  counts, names, IDs, versions, and collection limits. An unavailable source
  is not reported as empty.
- **Environment Topology:** SVG views show explicit backup, repository, proxy,
  and host relationships without inferring runtime data paths or site locations.
- **Architecture Workshop:** plan from the same snapshot. Compare observed and
  proposed designs, assign sites, add or retire resources, and save private
  plan files. The example models an off-site copy, an encrypted VBR configuration
  backup, and a compatible standby server for manual recovery. Inspired by
  Vince’s Veeam Architecture Challenge workshop.
- **PQC readiness:** `MP.VBR.4033` requires positive evidence of the configured
  TLS listener’s approved post-quantum key exchange and certificate path. It
  does not establish PQC readiness for other listeners or workloads.
- Published a sanitized interactive lab sample, clarified the supported build
  families in the baseline refresh, and documented the REST cache contract.

## Upgrade and report behavior

The pack keeps its existing ID, 35 controls, and documented PowerShell, Maester,
and VBR version floors. `MP.VBR.0001` is a separate unscored inventory step;
exclude it with `-ExcludeTestId MP.VBR.0001` when a report should not contain
the additional inventory. Standard native Maester runs render the three tabs.
Use `Invoke-VbrAssessment -OutputFolder ./reports` with the validated Maester
3.0.0 renderer for theme synchronization across attachments.

The workshop has no writeback or deployment automation. Suggested site roles
are not proof of physical separation. Restore readiness, automatic failover,
compatibility with a proposed design, and compliance are not validated by the
workshop. Treat report exports and plan files as private.

## Validation

- 104 Python tests, 544 Pester tests, and 91 installed-pack native scenarios passed.
- Chromium checks covered all three inventory tabs, theme switching, and
  workshop draft editing, export, and import.
- The retained Windows VBR 13.2 lab produced a new report over verified HTTPS.
  The published sample preserves the run’s outcomes and workshop relationships
  with anonymized resource names and identifiers; raw lab artifacts are excluded.
