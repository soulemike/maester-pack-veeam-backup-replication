function Test-Vbr5012 {
    [MaesterTest(Id = 'MP.VBR.5012', Title = 'Credential Guard runtime (not implemented)', Product = 'Veeam Backup & Replication', Feature = 'Windows host hardening', Area = 'Security', Severity = 'Info', Service = 'None', HelpUrl = 'https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:NotCollected', 'Alignment:NoDirectAlignment', 'PlannedControl:nist-csf-2.0:PR.PS-01', 'PlannedControl:nist-800-53-r5:CM-6'))]
    [CmdletBinding()]
    param()
    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Windows-host validation is not implemented; no OS instance was inspected.' -Result 'Credential Guard current state: Not assessed. Required state: approved Credential Guard protection enabled and running on the actual Windows host.'
    return $null
}
