# Veeam Backup & Replication Checks

![Veeam Backup & Replication — Security checks for stronger resilience](assets/banner.png)

This read-only community Maester pack checks Veeam Backup & Replication (VBR)
backup settings, jobs, and recovery evidence. It includes **35 controls**. Veeam
Software does not endorse this pack and is not affiliated with it.

## Quickstart

Use a fresh **PowerShell 7.4 or later** session, **Maester 3 or later**, and a
supported **VBR 13.1 or 13.2** server. Use an approved VBR account and a
trusted HTTPS address. A Backup Administrator can change VBR settings even
though the pack only reads evidence.

Skip either install command if you already installed that item. Review the
pack before you approve it in Maester. Replace the example HTTPS address. When
Maester prompts you, enter your VBR username and password.

```powershell
Install-PSResource -Name Maester -Scope CurrentUser
Install-MtPack -Source 'soulemike/maester-pack-veeam-backup-replication/pack'
Connect-Maester -Service VBR.RestApi -ServiceSetting @{
    Server = 'https://vbr.example.net'
    # Uncomment only for an approved temporary first run without certificate trust.
    # SkipCertificateCheck = $true
}
Invoke-Maester -Pack VBR -SkipBuiltIn
```

Keep certificate validation on. The optional bypass disables server-identity
verification. Read [certificate setup and risks](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/setup.md#rest-endpoint-and-tls)
before using it for an explicitly approved temporary first run.

By default, the pack checks supported jobs, repository state records, and
protected objects that the API can show. Saved settings can change the scope or rules.

## Review results

Open the HTML report and expand a control. Compare **Current state** with
**Required state**. The API may not show assets that have never been backed up.
A pass does not prove that every asset is protected or that a restore will succeed.

Use **Environment Summary** to review inventory without scoring it. See
[inventory coverage and limits](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/environment-summary.md) for all three
inventory tabs, or [download the sanitized sample report](https://raw.githubusercontent.com/soulemike/maester-pack-veeam-backup-replication/main/samples/veeam-lab-sample.html)
and open the saved HTML file in your browser.

## More information

- [Detailed setup](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/setup.md): identity, certificate trust, credentials, and installation.
- [Baseline and scope](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/baseline.md): policy, result interpretation, and scope options.
- [Troubleshooting](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/troubleshooting.md).
- [Compatibility and validated versions](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/compatibility.md).
- [PQC readiness](https://github.com/soulemike/maester-pack-veeam-backup-replication/blob/main/pack/docs/pqc-readiness.md): observed certificate and TLS requirements.
