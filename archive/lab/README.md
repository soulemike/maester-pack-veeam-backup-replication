# Private two-VM deployment qualification

This harness is preparation code, not evidence that a deployment or E2E run succeeded.
Use a separately approved existing resource group and a new West US 3 VNet. Do not
modify its unrelated VMs or networks. The VBR Windows VM also runs the test
controller locally; the protected Windows Agent VM is managed over private SSH
and Veeam's scoped private service ports. No third controller VM is assumed.

Standard public IPs provide explicit outbound connectivity for installer/package
downloads. NSGs deny all unapproved inbound access, including public SSH, RDP,
WinRM and REST. Only the two lab private IPs may reach the declared peer services.
No peering or modification of the existing controller's network is required.

Launch the supervised worker with `setsid --wait` (not bare `setsid`) so its
completion represents the worker, not a detached launcher. Azure guest readiness
and each uniquely named managed command's terminal state must be checked.
Windows firewall single-host scopes are normalized: an address and that address
with `/32` are equivalent, but wider networks and `Any` are rejected.

Transfer the approved ISO, license and reviewed source package with SCP. An
explicitly approved, temporary TCP 22 rule permits only the current controller's
outbound IPv4 /32 to the VBR VM. Bootstrap and host-key retrieval use Azure's
authenticated control plane. SSH is key-only with pinned host keys; the Agent VM
has no public SSH rule. Remove temporary access after transfers, and use a guest
scheduled firewall cleanup as an independent access-expiry safeguard. No Blob
account, storage-key fallback or automatic role assignment is used.

Before creating VMs, validate both independent Azure shutdown schedules with exact
future target IDs. If Azure rejects a pre-created future-target schedule, stop:
do not create an unguarded VM or silently weaken the independent-janitor gate.
The primary runner must deallocate only manifest-owned, tag-verified VMs in finally
on success/failure/deadline, then verify `PowerState/deallocated`. Never delete the
resource group, start a deallocated VM without a separately recorded repair-window
approval, or destroy retained disks/resources.
Installer-required reboots are allowed only for an owned VM verified as running.
Repairing a deallocated VM additionally requires explicit approval bound to that
run's unchanged operating window. A repair does not reset or extend the deadline.
Extracted guest source and pack locks are keyed by the verified bundle hash;
scenario reports include an attempt ID rather than reusing old output directories.
VBR 13.1 installation validates answer-file schema `1.1` against the template on
the hash-verified ISO. SDK seeding runs under the pinned PowerShell 7.7 runtime;
Windows PowerShell 5.1 is bootstrap-only. For an explicitly approved self-signed
deployment, capture the server certificate's exact SHA-256 identity out of band
through Azure-authenticated inspection and Azure-pinned SSH. Seeding validates its
pin, SAN, validity, server-auth EKU, constraints and RSA self-signature before
adding only its public certificate to the owned guest's LocalMachine Root store.
Veeam's generated authority certificate is allowed only with the exact pin,
critical CA path length 0, Veeam's certificate marker and server-auth-only EKU;
unrelated or unconstrained CAs are rejected.
A strict credential-free TLS handshake with the SDK's exact guest hostname and
certificate pin must pass before SDK credentials are sent. REST separately needs
a strict TLS/API challenge on its declared endpoint before a REST password is sent.
The same certificate is retained, not swapped on
retry. Missing pins fail closed; fresh installs need a separate two-phase pin
capture before seed. Never force-accept a certificate or bypass TLS validation.
SDK readiness waits for the installed backup, REST, backup-update and distinct
`VeeamUpdaterSvc` services within one bounded ten-minute budget. Disabled services
fail closed; no update installation or service-startup-policy change is requested.
An installed repair may reuse staging without retransferring the ISO only when
the pinned-SSH response proves the exact guest, stage owner, successful install
receipt owner and installed service. Any unverified receipt uses normal media
transfer/hash validation. This is not evidence of backup or E2E qualification.
For Windows Agent 13, private control traffic requires VBR-to-Agent TCP 6184–6195
and Agent-to-VBR TCP 10005, in addition to installer/data ports. These rules are
restricted to the declared private peer `/32`, never public access. A synchronous
backup command returning is not success: the exact job's new session must be
stopped with result `Success`, followed by actual backup/object evidence.
Completed bootstrap and credential-cleanup commands may be retired to stay within
Azure's managed Run Command limit. Retirement requires exact VM ID, run/hostname
binding for bootstraps or the exact run-owner check for cleanup scripts, and a
terminal state. The command evidence is archived privately before removal.
Remove the copied guest SSH private key and plaintext credential file on every
terminal run path. A later approved operating window must generate fresh keys and
credentials rather than reuse retained guest secrets. Fresh key/credential
generation is an operator prerequisite, not automatically enforced by `--resume`.
Before fresh staging, up to two prior owned managed cleanup commands in the manifest
must each prove the exact original script, owned old VM, terminal successful exit,
and `CLEANUP_OK`, then be deleted with confirmed absence. Pending or unverified
prior cleanup blocks fresh bootstrap and SCP; it never extends the four-hour window.
Guest-secret cleanup prefers the current local private key and exact pinned host
keys: Agent SSH is forwarded only through VBR's pinned SSH endpoint; VBR uses direct
pinned SSH. Each successful removal must produce one matching nonce-bound JSON
receipt for host, purpose, run and absent secrets/key. If pinned SSH fails, the
owned running VM may use an exact-source Azure managed-command fallback with the
same receipt proof. Missing proof is a cleanup failure, not a successful removal.
Guest-secret cleanup has one shared six-minute budget, followed by two NSG
requests of up to two minutes each, before attempting deallocation. Cleanup failures
are recorded privately and deallocation is always attempted in `finally`.
The staged license and ISO remain on retained disks; a deallocated VM is not
started implicitly for secret removal, and unsuccessful removal is reported.

Fresh window passwords are synchronized only into the exact journaled, non-admin
`vbrsvc`/`vbrread` SIDs and the GUID-verified Agent credential. Existing credentials
require an exact run-named protection-group/target/reference binding or a full-RunId
creation marker; username matching alone is never ownership proof. Journals are
written atomically and invalid/foreign/ambiguous state fails closed. Credential
rotation preserves IDs, usernames, types and job references. After rescan, the
single expected computer must be freshly connected, Online and Agent Installed,
and its private control listener must be reachable before backup starts.
The existing encryption key is retained; its original creation-window password,
not a later fresh window's unused encryption value, is needed for optional restore.

Self-signed trust retention requires explicit approval and is journaled under
`C:\mpvbrlab\sdk-trust.json`. Only the public certificate is imported; its private
key remains in the guest's original store. The root entry persists on the retained
guest until removed. Expired/replaced certificates require renewed out-of-band
validation. To remove it on that guest, first verify the journal's RunId and exact
fingerprint, then remove only `Cert:\LocalMachine\Root\<journaled-thumbprint>`.
Never remove unrelated roots.

An explicit per-run user waiver can select active-task-only deallocation instead
of the independent timer. That mode has cleanup on completion and graceful
cancellation, but **cannot guarantee deallocation after SIGKILL, a controller
crash or loss of the supervising session**. Never infer this waiver or silently
enable it. Record the approval privately and retain exact-ID recovery commands.

Run inputs, credentials, shutdown evidence and live native reports belong under
`.private/e2e/<run-id>/`, which is Git-excluded. Verify local report checksums before
completion. A report-copy failure must not delay deallocation; keep the private
remote copy for recovery. Do not publish live results or outcome summaries without
the required disclosure authorization. The approved runtime, retention, ownership
and any explicit spending-cap waiver must be recorded privately for each run.

## Retained report-only assessment (separate operating window)

`scripts/run_retained_assessment.py` is **not** the seed/full E2E runner. Its
`inspect` phase validates the existing private full-scope report without Azure,
guest execution or a new operating window:

```sh
python3 archive/lab/scripts/run_retained_assessment.py inspect --source-window "$APPROVED_PRIVATE_REPORT"
```

Only after the revised GA package and its offline review are complete, and the
operator has explicitly approved the two retained VMs' restart, run from an
existing approved `az login --identity` session with no credential fallback:

```sh
python3 archive/lab/scripts/run_retained_assessment.py launch --source-window "$APPROVED_PRIVATE_REPORT" --ga-reviewed-and-start-approved
```

Set `APPROVED_PRIVATE_REPORT` to the approved directory under
`.private/e2e/<owner-run-id>/` before either command. The launch creates a
**new** private, single-use window manifest at that moment,
with an at-most-two-hour deadline and 30-minute cleanup reserve. It selects
only approved `server`/`vbrReader` REST credentials without rotation (this
report-only window has explicit waiver of the full-run fresh-credential rule),
generates a fresh controller-only SSH key,
verifies exact VM ownership and previously pinned host keys, and starts only
those two retained VMs. Neither controller private key nor Agent host-key file
is staged on either guest. The guest installs a positive-allowlist bundle of
the hash-verified GA pack, Maester/Graph/Pester packages and report-only guest scripts
in a new attempt directory; it neither invokes `Start-E2E.ps1` nor seeds,
restores or starts a backup. It checks approved IDs against live
`Get-VbrInventory` results and runs the complete native pack with the unchanged
14-day/point policy, including 3007. Optional `--service-class-policy` points
to an explicitly prepared private JSON file with exactly `Classes` containing
`Lab14Day`/`Lab28Day` assessment-only labels, 14/28 minimum retention days,
approved weekday arrays and a disjoint assignment of the selected job IDs.
Omitting it leaves the service-class control unconfigured/Investigate; do not
invent an organizational classification. A failure in 3007 is not a reason to
relax the threshold. GET-only API route receipts record status/revision but
never bearer tokens or response bodies. Reader-profile inventory has a separate
receipt from the administrator-only full native assessment. Reports remain
private and indicate
only the selected jobs, repositories and historical object candidates, never
global asset coverage or all-green qualification.

The approved window records a separate supervised-no-independent-timer waiver
with the acknowledged SIGKILL/supervisor-loss risk; both approval and window
authorization must contain the waiver before launch. Bundle packaging requires
`pack/tests/suite.json` and includes only allowlisted pack companions, never
installer, seeder or full-E2E guest scripts. Completion additionally requires
a null native error, Maester 3.0.0, and executed matrices covering the exact
21 IDs in both bundled tests and catalog; individual Fail or Investigate
results remain evidence, not a reason to change VBR settings.

The foreground runner checks report archive size and SHA-256 and attempts
guest secret/key cleanup, restricted SCP closure and deallocation of both
tag-verified retained VMs in `finally` even on report failure. Inspect the
new window's `deallocation.json` and `completion.json`; if deallocation is
incomplete, recover immediately using the exact owned VM IDs. As with other
active-task-only windows, SIGKILL or supervisor loss cannot guarantee cleanup.
The guest best-effort logs out of its diagnostic REST session and deletes only
its attempt credential subset; the controller verifies task-owned key/secret
cleanup on each running VM. A non-running guest receives no cleanup command:
its stage journal may prove no task-owned staging, otherwise cleanup remains
unresolved. Pending or unverified-ownership commands are not retired;
terminal, source-verified failed cleanup commands can be retired as failed evidence.
Do not run `run_e2e.py` or `run_direct_multi.py` for this report-only task.
