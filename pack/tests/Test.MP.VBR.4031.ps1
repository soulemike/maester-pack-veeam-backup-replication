function Test-Vbr4031 {
    [MaesterTest(Id = 'MP.VBR.4031', Title = 'Review VBR application access and secret metadata', Product = 'Veeam Backup & Replication', Feature = 'Identity review', Area = 'Security', Severity = 'Info', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Applications/index.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param()
    Invoke-VbrNativeControl '4031' @{}
}
