function Test-Vbr5010 {
    [MaesterTest(Id = 'MP.VBR.5010', Title = 'WDigest effective Windows host configuration (not implemented)', Product = 'Veeam Backup & Replication', Feature = 'Windows host hardening', Area = 'Security', Severity = 'Info', Service = 'None', HelpUrl = 'https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/configuring-additional-lsa-protection', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:NotCollected', 'Alignment:NoDirectAlignment', 'PlannedControl:nist-csf-2.0:PR.PS-01', 'PlannedControl:nist-800-53-r5:CM-6'))]
    [CmdletBinding()]
    param()
    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Windows-host validation is not implemented; no OS instance was inspected.' -Result 'WDigest current state: Not assessed. Required state: effective WDigest credential caching disabled on the actual Windows host.'
    return $null
}
