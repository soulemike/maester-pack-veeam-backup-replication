function Test-Vbr5014 {
    [MaesterTest(Id = 'MP.VBR.5014', Title = 'Effective Windows Firewall profiles and inbound scope (not implemented)', Product = 'Veeam Backup & Replication', Feature = 'Windows host hardening', Area = 'Security', Severity = 'Info', Service = 'None', HelpUrl = 'https://learn.microsoft.com/en-us/windows/security/operating-system-security/network-security/windows-firewall/', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:NotCollected', 'Alignment:NoDirectAlignment', 'PlannedControl:nist-800-53-r5:SC-7'))]
    [CmdletBinding()]
    param()
    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason 'Windows-host validation is not implemented; no OS instance was inspected.' -Result 'Windows Firewall current state: Not assessed. Required state: effective profiles and inbound rule scopes match approved Windows host boundary policy.'
    return $null
}
