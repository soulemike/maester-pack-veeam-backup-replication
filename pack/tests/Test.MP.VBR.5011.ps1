function Test-Vbr5011 {
    [MaesterTest(Id = 'MP.VBR.5011', Title = 'LSA protected process runtime (not implemented)', Product = 'Veeam Backup & Replication', Feature = 'Windows host hardening', Area = 'Security', Severity = 'Info', Service = 'None', HelpUrl = 'https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:NotCollected', 'Alignment:NoDirectAlignment', 'PlannedControl:nist-csf-2.0:PR.PS-01', 'PlannedControl:nist-800-53-r5:CM-6'))]
    [CmdletBinding()]
    param()
    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Windows-host validation is not implemented; no OS instance was inspected.' -Result 'LSA protected process current state: Not assessed. Required state: approved LSA protection enabled and effective at runtime on the actual Windows host.'
    return $null
}
