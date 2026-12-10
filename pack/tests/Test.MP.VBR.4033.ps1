function Test-Vbr4033 {
    [MaesterTest(Id = 'MP.VBR.4033', Title = 'Verify VBR certificate and observed TLS PQC readiness', Product = 'Veeam Backup & Replication', Feature = 'Cryptography', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev3/tag/SectionOverview/index.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param()
    Invoke-VbrNativeControl '4033' @{}
}
