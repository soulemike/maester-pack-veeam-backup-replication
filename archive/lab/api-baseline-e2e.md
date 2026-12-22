# Read-only API baseline qualification

`scripts/run_api_baseline_ssh.py` is the preferred qualification route for the
retained lab. SSH/SFTP carries source files, execution and reports. Run Command
is limited to authenticated SSH bootstrap/host-key retrieval and fallback cleanup.
The managed-command-only runner remains available for isolated diagnostics.
Neither tool is installed with the pack or provisions VMs,
start the analyzer, run backups/restores, or change Veeam configuration.

## Required approvals

- Explicit approval to start only the retained VBR VM and deallocate it afterward.
- Explicit approval of supervised cleanup without an independent shutdown timer.
  A controller crash or forced termination can leave the VM running; the private
  authorization receipt records the exact recovery target.
- Explicit approval for temporary key-only SSH from the controller's IPv4 /32.
  The task-added key and guest firewall/NSG rules must be removed afterward.
- A private retained-lab manifest and the current approved REST credentials.
  Provisioning passwords are not a fallback.

The Agent VM must remain deallocated. Existing ingress rules, VM ownership tags,
credentials, foreign authorized keys and other managed commands are not modified.
Deallocation is completion-driven; requests, pipes and processes remain bounded.

If preflight finds broader existing Windows firewall rules, do not change them
or silently bypass the check. `--accept-existing-guest-firewall` requires explicit
approval to preserve that lab configuration and enforce public SSH restriction
at the Azure NSG instead. This exception is recorded privately and is not an OS
hardening validation or permission to alter unrelated rules.

## Before starting

Run the offline, native and browser validation. Supply the direct native report
as `--html-template`, not a wrapper-modified HTML report. Measure the gzip size
of its embedded native dataset with headroom for `--estimated-report-bytes`.
All authorization flags default off; the tool records approval before VM start.

The SSH tool stages only reviewed pack files and uses hash-verified existing
modules. A memory-only RSA key in a pinned SSH session receives an encrypted
credential envelope over stdin and passes the credential in-process. It does not
send plaintext credentials in CLI arguments, script parameters or new files.
Windows-host placeholders remain Skipped; SSH is assessment tooling, not OS validation.

## Results and cleanup

The preferred route copies the original native HTML and JSON over pinned SFTP
and requires their guest checksums to match. The managed-only diagnostic route
reconstructs HTML from the native dataset only when its pinned template and full
guest HTML checksum match exactly. No route manufactures or edits test results.
Add `--include-environment-summary` to an SSH assessment to include and verify
the unscored Environment Summary, Environment Topology, and Architecture Workshop
attachments. Their private inventory is not available through the managed-only
diagnostic route. With approval, `--reuse-running-vbr` leaves an already-running
VBR VM running and still requires the Agent VM to be deallocated.
Copies of HTML and decoded JSON stay under a task-specific `.tools/` folder and
private receipts stay under `.private/e2e/<run>/`. Never commit those artifacts.

Cleanup removes only task-owned processes, key material and temporary access,
then deallocates VBR and verifies that the Agent remains deallocated. Findings may
legitimately Fail or Investigate; Windows-host placeholders must remain Skipped.
Do not describe that API qualification as Windows OS-instance validation.
