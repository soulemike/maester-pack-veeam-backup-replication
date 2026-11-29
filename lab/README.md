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
Windows PowerShell 5.1 is bootstrap-only. The SDK connection also requires a
trusted backup-server TLS certificate before subsequent certificate configuration
can run. A TLS handshake failure stops the seed; do not force-accept a certificate
or bypass validation to qualify the lab.
Completed bootstrap commands may be retired to stay within Azure's managed
Run Command limit. Retirement requires exact VM ID, run/hostname script binding
and a terminal execution state; the command evidence is archived privately first.
Remove the copied guest SSH private key and plaintext credential file on every
terminal run path. A later approved operating window must generate fresh keys and
credentials rather than reuse retained guest secrets. Fresh key/credential
generation is an operator prerequisite, not automatically enforced by `--resume`.
Guest-secret cleanup has one shared six-minute budget, followed by two NSG
requests of up to two minutes each, before attempting deallocation. Cleanup failures
are recorded privately and deallocation is always attempted in `finally`.
The staged license and ISO remain on retained disks; a deallocated VM is not
started implicitly for secret removal, and unsuccessful removal is reported.

Known seed-repair limitation: after a run creates journaled `vbrsvc`/`vbrread`
accounts or VBR Agent credentials, a later window's fresh passwords are not yet
synchronized into those retained objects. Do not treat a cross-window seed as
qualified until ownership-checked account/credential rotation is implemented and
tested. The SDK's initial trusted-certificate provisioning is also a prerequisite,
not something the later certificate-configuration helper can bootstrap.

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
