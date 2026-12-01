# Veeam Backup & Replication Checks

Community project; not affiliated with or endorsed by Veeam Software.

This Maester pack assesses Veeam Backup & Replication (VBR) through its REST API. Start with the [pack guide](pack/README.md), then follow [setup](pack/docs/setup.md) and [compatibility](pack/docs/compatibility.md). The [baseline guide](pack/docs/baseline.md) explains how to select assessment scope; [troubleshooting](pack/docs/troubleshooting.md) covers common connection and inventory problems.

## Quick start

Use PowerShell 7.4 or newer. Install Maester and the pack in a project directory. The source path deliberately selects the repository's `pack` subfolder:

```powershell
Install-PSResource Maester -Version '3.0.0-rc83' -Prerelease -Scope CurrentUser
Import-Module Maester

New-Item -ItemType Directory -Path './Assessment' -Force | Out-Null
Set-Location './Assessment'

Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack@main' -Scope Project -IncludeRecent
```

`-IncludeRecent` explicitly opts into installing a recent commit before the normal new-commit cooldown ends. Review and accept any risk prompt interactively; do not automatically accept high risk. After installation, continue with [assessment setup](pack/docs/setup.md) to connect to VBR, review inventory, and explicitly choose the expected jobs, repositories, and protected objects before running checks.

The pack is read-only: it does not create jobs or backups, change VBR settings, or grant roles. The standard assessment command and the report wrapper are documented in the [pack guide](pack/README.md).

## Repository layout and existing installations

`pack/` is the complete installable Maester Pack. `archive/` preserves lab tools,
development tests and historical design notes; none are included when installing
the documented `/pack` source. Native assessment controls remain in `pack/tests/`.

If you previously installed the repository root, install the new `/pack@main`
source using the command above. Let Maester update its configuration and lock;
do not edit the pinned files manually. Existing locks pinned to an older commit
can still refer to that commit's old layout.
