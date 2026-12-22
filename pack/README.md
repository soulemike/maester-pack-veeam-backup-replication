# Veeam Backup & Replication Checks

![Veeam Backup & Replication — Security checks for stronger resilience](assets/banner.png)

Read-only community Maester pack with **35 controls**. Not affiliated with or
endorsed by Veeam Software.

## Quickstart

Use a fresh **PowerShell 7.4+** session with VBR **13.1 or 13.2**, an approved
VBR REST identity, and a trusted HTTPS endpoint. A Backup Administrator identity
can modify VBR even though this assessment only reads evidence.

Install once; skip the install commands if Maester and the pack are already
installed. Review Maester's pack approval prompt before allowing its code to run.
Replace the example server address with your target VBR HTTPS address. The
connection prompts for your VBR username and password.

```powershell
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    # Replace this with your target Veeam Backup & Replication server's HTTPS address.
    Server = 'https://vbr.example.net'
    # Uncomment only for an approved temporary first run without certificate trust.
    # SkipCertificateCheck = $true
}
Invoke-Maester -Pack VBR -SkipBuiltIn
```

For an explicitly approved temporary first run, the commented certificate-check
bypass is available above. It disables server-identity verification; see
[certificate setup and risks](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/setup.md#rest-endpoint-and-tls) before using it.

The run checks all API-visible supported jobs, repository state records, and
protected objects by default. Saved scope or policy settings may change that.

## Review results

[Download the interactive sample report](https://raw.githubusercontent.com/soulemike/maester-pack-veeam-backup-replication/main/samples/veeam-lab-sample.html) and open the saved HTML file in your browser. It is derived from a sanitized Azure lab run and includes Environment Summary, Environment Topology, and Architecture Workshop.

Open **Environment Summary** from the VBR pack navigation in the HTML report
for API-visible inventory counts, versions, identifiers, and relationships. It
does not score the environment. [See coverage and limits](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/environment-summary.md).

Open the generated HTML report and expand a control to compare **Current state**
with **Required state**. Results reflect collected API evidence; assets never
backed up may not be discoverable, and a passing rule does not prove every asset
is protected or that a restore will succeed.

## More information

- [Detailed setup](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/setup.md): identity, certificate trust, credentials, and installation.
- [Baseline and scope](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/baseline.md): policy, result interpretation, and scope options.
- [Troubleshooting](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/troubleshooting.md).
- [Compatibility and validated versions](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/compatibility.md).
- [PQC readiness](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/pqc-readiness.md): observed certificate and TLS requirements.
