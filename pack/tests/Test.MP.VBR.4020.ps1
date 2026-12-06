function Test-Vbr4020 {
    [MaesterTest(Id = 'MP.VBR.4020', Title = 'Review Veeam-reported Security Analyzer findings', Product = 'Veeam Backup & Replication', Feature = 'Security Analyzer', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/security_analyzer.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param()
    Invoke-VbrNativeControl '4020' @{}
}
