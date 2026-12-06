function Test-Vbr4032 {
    [MaesterTest(Id = 'MP.VBR.4032', Title = 'Review current-run authentication provenance', Product = 'Veeam Backup & Replication', Feature = 'Identity review', Area = 'Security', Severity = 'Info', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/Login/index.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param()
    Invoke-VbrNativeControl '4032' @{}
}
