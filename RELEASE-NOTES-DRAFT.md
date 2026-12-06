# Release notes draft

**Draft — no new release published.** The sections below distinguish the `v0.6` tag from
the upcoming release, which has no tag or version number yet.

## v0.6

This is a free, MIT-licensed community Maester pack, not affiliated with or
endorsed by Veeam. It produces native HTML/JSON findings for operational review.

The `v0.6` tag contains 22 controls for read-only assessment of Veeam Backup &
Replication (VBR) through its REST API. It covers server build and repository
state (1001–1002); configuration-backup settings (2001–2003); backup-job
retention, schedules, health checks and optional job-design policies
(2010–2016); protected-object restore-point freshness, backup outcomes, running
jobs, repository capacity and configuration-backup age (3001–3007); and
encryption settings plus application-aware processing settings (4001,
4010–4011).

By default, checks assess supported VBR-managed Agent, VMware and Hyper-V jobs
and API-visible inventory without direct hypervisor logins. Explicit
scope IDs and `VBR.ScopeMode = 'Explicit'` are optional overrides. Tag
preference, service-class policies and a designated catch-all job require
explicit configuration; they are not assumed site policy.

The connector uses password authentication. Its default profile is
`OperationalReader`; `ComprehensiveAdministrator` is an explicit opt-in for
administrator-only evidence. The pack issues API reads only, but a Backup
Administrator identity is still privileged and can modify VBR.

### Requirements and limits

- Maester 3+ and PowerShell 7.4+.
- VBR 13.1 baseline 13.1.2.57 and REST API 1.3-rev2.
- Assessment scope is limited to evidence exposed by the supported VBR REST API.
  The pack does not connect directly to hypervisors or collect operating-system
  evidence.
- Results are not Veeam certification, a complete asset inventory, proof of
  independent backup copies, or validation of a successful restore. Site policy
  and adequate evidence are still required.
- Native framework references cover selected evidence only; they do not
  represent full framework compliance.

## What's new — upcoming release (version TBD)

This section describes the current upcoming-release candidate, not `v0.6`.
No new release tag or published release has been created.

- **Five additional active controls:** 1003 reviews the age and terminal health
  of the last Veeam-reported Security Analyzer run; 4020 reviews aggregate
  Veeam-reported best-practice findings; 4030 and 4031 provide advisory reviews
  of VBR users/groups/roles/MFA and application inventory metadata; 4032 records
  connection and transport provenance. These do not validate Windows settings,
  account state or application secrets. Analyzer checks read reported results;
  they do not start an analyzer run.
- **Application authentication:** supports VBR 13.2 (minimum 13.2.0.193) with REST
  1.3-rev3, using client credentials over HTTPS. The flow has no refresh-token
  renewal or password fallback. Application inventory generally requires a
  separate approved administrator identity; applications cannot receive the
  built-in Backup Administrator role.
- **Automatic identity-access discovery:** by default, the connector checks the
  same users or applications inventory used by the identity review. A unique
  identity match can report directly assigned roles; unavailable inventory
  (403/404) is explicitly reported as assumed reader. Effective and
  group-inherited roles remain unverified. Each administrator-only assessment
  request is still independently authorized. `OperationalReader` remains
  accepted as a legacy restriction, not a required connection selection.
  Connection details no longer display profile or internal access-mode labels;
  they show discovered roles, access evidence, authentication, API revision and TLS.
- **More explicit retention and outcome handling:** job retention must be
  day-based; restore-point-based job retention fails with migration guidance.
  Control 2011 skips only when the
  complete, nonempty assessed job set has verified day-based retention.
  Control 3002 checks each enabled job's latest backup result, with bounded
  retry correlation, rather than treating all historical sessions as its
  result. Control 4011 is now an informational advisory that Investigates; it
  is not a mandatory pass/fail requirement.
- **Report and framework refinements:** required state appears before evidence,
  table headers repeat on long tables, and analyzer run health is distinguished
  from aggregate findings. Native framework IDs are normalized, and all tests
  credit `TidusandYuna`; mapped references remain a limited evidence crosswalk, not
  certification or full coverage.

The upcoming pack contains 34 controls: 27 active API/provenance checks and
seven Windows-host placeholders (5010–5016) that always return **Skipped**.
Those placeholders are not implemented security checks and collect no host or
operating-system evidence. Administrator-only evidence that is unavailable
returns **Investigate**, not a pass, with a prominent permissions notice explaining
why the evidence is unavailable and how to collect it with an authorized identity.

### Upcoming-release setup

Use PowerShell 7.4+ and Maester 3+. Connect to the HTTPS address of the VBR
server with an approved identity, then run the pack:

```powershell
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
}
Invoke-Maester -Pack VBR -SkipBuiltIn
```

Replace the example address. Review Maester's pack approval prompt. Certificate
validation should remain enabled; see the setup guide before considering any
temporary certificate-check bypass. The install source may select a stable
published release rather than this unpublished draft.

## Before publication

Confirm the upcoming release version/tag, publication status and installation
source behavior. Recheck the control inventory, authentication requirements,
profile behavior, current compatibility statement and validation evidence
against the final tagged release. Candidate validation must identify its tested
commit and limits; do not present it as qualification of a later release.

### Current candidate validation

The current-code Windows VBR 13.2 lab run at **`2ac4e15`** completed all 34 controls:
**13 Passed, 5 Failed, 8 Investigate, 8 Skipped and zero Errors**. Auto connection
discovery reported a direct Backup Administrator assignment; HTTPS identity,
report integrity and cleanup were verified. This does not qualify the `v0.6` tag,
automatic reader/application fallback, direct hypervisor membership or Windows
security. See [compatibility and qualification](pack/docs/compatibility.md).
Rerun qualification if pack logic changes before the release is tagged.
