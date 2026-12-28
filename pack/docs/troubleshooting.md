# Troubleshooting

Start with the warning or failed control. Check the matching step in
[setup](setup.md). Do not change the scope, disable security controls, or lower
policy thresholds just to get a pass.

## Installation is blocked

If Maester reports a cooldown, follow the [installation cooldown steps](setup.md#pack-installation-and-cooldown).
A cooldown is not a connection failure. If your installed instructions differ
from this site, use `Get-MtPack` to check the installed version and commit.

## Inventory is empty or incomplete

The default assessment uses `VBR.ScopeMode = All`; an empty expected-ID list is
not a request to skip that object type. Check the report's scope disclosure for
visible counts, excluded job types, orphaned backups, limits and unresolved
identity. Partial discovery is not a clean pass. If no supported inventory is
visible, verify the VBR account's permissions and the intended server.

If you deliberately want only declared IDs, set `VBR.ScopeMode = Explicit` and
provide the applicable lists. To narrow an All-mode assessment, a nonempty ID
list overrides discovery for that axis. Never substitute a partial candidate
list just to avoid an Investigate result.

For new design controls, an empty service-class policy or an unconfigured
hypervisor preference is Investigate, not a collection failure. A job outside
the qualified VMware/Hyper-V models cannot supply tag-selector evidence; scope 2014 using
per-test settings. Conflicting/duplicate class assignments or indistinguishable
class requirements need policy correction, not a naming convention. See
[job-design configuration](job-design.md).

For 2016, supply either `VBR.CatchAllJobName` or `VBR.CatchAllJobId`. Names are
literal, exact and case-insensitively matched; use an ID if the name is ambiguous.
If both are supplied, they must agree. A missing or invisible job Investigates,
not an automatic pass or a role-elevation request. Passing checks only that
designated job's configured state, not whether every asset belongs to it.

- Confirm the intended VBR server and identity visibility. Auto discovers directly assigned roles from the users/application inventory when a unique identity matches. If inventory is denied or unavailable, details explicitly show assumed reader. Ask the VBR administrator to verify inherited group roles or ambiguous identity names.
- An empty candidate list is not an “assess everything” result. Check the server, identity, and intended scope before proceeding.
- Protected-object candidates are requested for selected jobs and can include historical objects. Review the names and IDs and select only the objects approved for assessment.
- If `Get-VbrInventory -JobId ...` reports `Complete = $false`, inspect its warnings and resolve truncation, missing data, or per-backup errors before using the results as expected scope. Do not blindly continue with a partial list.
- A job may not yet have enough history for the configured point-count or daily-window requirement. 3006 checks the listed-point count; 3007 checks the configured complete UTC-date window. Missing required evidence is not fixed by adding unrelated jobs to scope.

## Administrator-only evidence in a reader run

Administrator-only API tests show a permissions notice when evidence is denied
or an explicit OperationalReader restriction prevents collection. Configuration
being unavailable does not mean it is disabled or missing. Reconnect without
the reader restriction using an approved identity authorized for the required
endpoint. No profile or administrator opt-in is needed for Auto detection.
For administrator-only identity inventory, use an authorized Backup Administrator
user account; applications cannot receive that built-in role. Other collection
or API-version limitations remain in the finding.
The notice does not elevate permissions, change results or affect skipped host checks.

## Connection fails

Check the version loaded in your session with `Get-Module Maester`. Use a stable
Maester 3 or later. To reproduce the tested setup, use **3.0.0 GA**. That version
does not accept `Disconnect-Maester -Service`. Start a fresh VBR-only session
when you need to use a different account.

`VBR.ConnectionFailed` deliberately hides potentially secret-bearing error
bodies. Diagnose in this order rather than pasting credential errors into an
issue:

| Check | Action when it fails |
| --- | --- |
| `Get-Service VeeamBackupRESTSvc` on Windows VBR | Missing: verify/repair VBR installation. Stopped: an approved administrator starts it and checks service errors. |
| TCP 443 or configured 9419 from the assessment host | Confirm listener, DNS/routing and narrowly scoped Windows/network/third-party firewall rules. |
| HTTPS server-time probe | Certificate error: approved trust chain and matching FQDN/SAN. HTML/404: confirm VBR endpoint and API path, not another Veeam product. |
| Login/account | Verify credentials, VBR Users & Roles, and the approved integration-account MFA/service-account setup. Do not disable human MFA. |
| Authenticated 403 | Ask the VBR administrator to verify the operation and object visibility; no automatic role or account fallback. |
| API revision/build error | Password defaults to VBR 13.1 / `1.3-rev2`; Application requires VBR 13.2.0.193 or newer / `1.3-rev3`. Do not force an older revision. |

1. Confirm the host name and configured REST listener with the VBR administrator. For VBR 13.1, HTTPS 443 is preferred; 9419 remains a backward-compatible endpoint.
2. From the assessment computer, test only the relevant port with `Test-NetConnection vbr.example.net -Port 443` (or `9419`). TCP reachability alone does not prove REST health.
3. If TCP fails, have the VBR/network administrator verify the REST service and a narrowly scoped firewall path from the assessment host. Do not disable a firewall.
4. If TLS validation fails, verify that the approved certificate is trusted and matches the exact FQDN or IP used. Prefer an approved CA certificate. Do not blindly trust a certificate fetched from the server.
5. Use the API probe in [setup](setup.md) to distinguish REST reachability from Maester configuration. An HTTP 401 indicates an API authentication challenge; 403 indicates insufficient authorization. Neither calls for automatic elevation.
6. Confirm the right Server and credential. Auto reads users or applications: 403/404 assumes reader and checks jobs visibility; other discovery failures fail closed. A missing or ambiguous identity match leaves assigned roles unknown, not reader by inference. Explicit OperationalReader avoids administrator discovery where prohibited. A previously recorded server GUID must still be verifiable on renewal. No setting grants permissions; see [VBR identity](setup.md#vbr-identity).

Avoid `SkipCertificateCheck` for normal operation: it disables server identity verification. `AllowHttp` is a separate client opt-in, not VBR's default transport, and sends credentials and evidence without TLS protection. Do not store either opt-in in persistent configuration. If certificate bypass is used for a controlled diagnostic, treat the result as untrusted and restore strict validation immediately.

For application authentication, confirm the application credential's client ID
and secret, VBR role, VBR minimum build, and REST revision. `AuthenticationMethod`
defaults to `Password`; application mode defaults to `1.3-rev3`. It cannot use
`1.3-rev2` or plaintext HTTP; those combinations are rejected
locally, with no password fallback. An application identity does not have the
Backup Administrator role, and Microsoft Graph credentials or managed identity
are not substitutes for VBR application credentials. Never include the client
secret or access token in a diagnostic, report, command argument, or issue.

## Results are Investigate or Fail

- **Investigate:** check whether data is absent, unknown, inaccessible, or incomplete. Correct endpoint, identity, inventory, or selection issues; do not infer missing facts.
- **Fail:** compare the finding with the configured requirement and the observed evidence. A known disabled protection setting or known policy shortfall should not be made compliant by lowering the baseline unless the policy owner explicitly approves that change.
- **3002:** the test assesses the latest completed backup result for each enabled job, not every historical run. Known disabled jobs are excluded and disclosed. A newer running or incomplete attempt, missing history, or no enabled jobs means Investigate; an older success does not supersede a newer attempt. Review the correlated run/retry chain and warnings.
- **4011:** this is an advisory that always returns Investigate with Info severity. Review the reported setting and explicit classification for each job against its workload; SQL Server and Active Directory are known relevant scenarios, but do not classify jobs just to change the outcome. The result does not establish application consistency or restore success.
- **3006 / 3007:** the default requires at least 14 actual listed points and 14 complete UTC dates before today, respectively. These are separate site-policy thresholds, unchanged by 2010/2011. Veeam's ordinary default for new jobs is 7 days; it is not equivalent to 14 restore points or the pack's 14-date window. Explicitly setting `RequiredRecoveryDays` to zero opts out and produces Investigate; use only when the policy owner approves the exception.
- **2010:** Requires day-based retention at or above `VBR.MinimumRetentionDays` (default 14). A verified point-based mode fails regardless of quantity; follow an approved site upgrade or migration to day-based retention. Unknown mode or unverified day quantity investigates. Assessment does not change VBR configuration.
- **2011:** This is a legacy migration-mode check, not a point-count threshold; `VBR.MinimumRestorePoints` remains for backward compatibility and no longer affects its result. Any known point-based mode fails regardless of quantity; a complete, nonempty assessed supported-job set with known day-based modes natively skips, not passes. Empty/incomplete scope or unknown mode investigates. Mixed known day/point modes fail; mixed day/unknown modes investigate. Mode detection is independent of quantity, so known day mode with unknown quantity may skip 2011 while 2010 investigates. VBR 13 deprecates point-based retention for new jobs; existing point-based jobs may continue after upgrade. The pack's migration policy does not claim Veeam requires these jobs to stop working. Do not convert days to points or change VBR configuration as part of assessment.
- **4030–4032:** These Info-severity security-review advisories always Investigate; they are not compliance verdicts. 4030 reads users at REST `1.3-rev2`, and 4031 reads registered applications at `1.3-rev3`; both endpoints are administrator-gated. 4032 reviews the current run's connection/authentication context. Review only the reported names, roles, MFA/service-account flags, owner, non-secret client ID and expiry where applicable. The checks do not establish underlying OS account enabled state or infer JWT configuration. Missing privileges or unavailable API evidence are not a clean result. Never share secret values from the connection or VBR console.

## Analyzer controls (1003 and 4020)

These checks report Veeam Security & Compliance Analyzer metadata and findings;
they do not validate Windows operating-system settings directly. Both require
administrator-authorized evidence. A missing required response key or failed HTTP
request, including 404, is **Error**; do not interpret it as no analyzer run or
an empty clean result. Verify the VBR endpoint, permissions, and supported API
response with the VBR administrator.

- **1003:** A recent `Success` result with typed `IsCanceled = false` reports run
  health, not an absence of findings. Failed, canceled, or older-than-policy
  metadata fails; the 48-hour default is site policy, not a vendor standard.
  `Warning` follows `VBR.WarningHandling` (default **Investigate**). Missing or
  invalid metadata investigates.
- **4020:** Findings have no run ID or timestamp. The test brackets the findings
  read with `LastRun` reads, but even an all-clear response is **Investigate**;
  it cannot establish that all returned findings belong to that run. A reported
  violation fails only when the run bracket is stable and valid. Run age is
  context here; apply the separate 1003 site-policy check. Review suppressed
  details in the Veeam console; notes are not displayed in report output.
- Check names and identifiers are retained rather than inferred from reported
  group names. Conflicting duplicates, unknown or suppressed states, and
  uncheckable items investigate. A findings cap or required-key/API failure is
  an error, not a truncated or clean pass.

## Windows-host placeholders (5010–5016)

These seven checks always return **Skipped**, including on Windows and when
Maester runs on the VBR server. They make no OS or VBR API calls, use no WinRM or
automatic remote access, and do not assess any Windows host. Skipped is not a
pass, a compliance result, or evidence that the setting is present. Backup
Administrator is a VBR role, not Windows logon or local-administrator access.
No local Windows collector or host-binding profile is implemented by these
placeholders; actual Windows state remains unassessed.

For parameter meanings and safe scope selection, see [baseline and overrides](baseline.md). For role requirements, see the [permission matrix](permissions.md).

Inventory, findings and reports contain infrastructure names and IDs. Keep them
private and remove them, along with credentials and tokens, before filing a public
issue.
