function Test-Vbr5016 {
    [MaesterTest(Id = 'MP.VBR.5016', Title = 'Local Administrators authorized membership (not implemented)', Product = 'Veeam Backup & Replication', Feature = 'Windows host hardening', Area = 'Security', Severity = 'Info', Service = 'None', HelpUrl = 'https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/manage/understand-security-groups', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:NotCollected', 'Alignment:NoDirectAlignment', 'PlannedControl:nist-800-53-r5:AC-6'))]
    [CmdletBinding()]
    param()
    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Windows-host validation is not implemented; no OS instance was inspected.' -Result 'Local Administrators current state: Not assessed. Required state: actual local Administrators membership matches the approved host-specific allowlist.'
    return $null
}
