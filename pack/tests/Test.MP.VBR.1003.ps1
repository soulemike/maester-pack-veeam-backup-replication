function Test-Vbr1003 {
    [MaesterTest(Id = 'MP.VBR.1003', Title = 'Veeam Security Analyzer last-run health and age', Product = 'Veeam Backup & Replication', Feature = 'Security Analyzer', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/security_analyzer.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Security', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.MaximumSecurityAnalyzerAgeHours')][int]$MaximumSecurityAnalyzerAgeHours = 48,
        [MaesterParameter(Setting = 'VBR.WarningHandling')][ValidateSet('Investigate','Fail')][string]$WarningHandling = 'Investigate')
    Invoke-VbrNativeControl '1003' @{ MaximumSecurityAnalyzerAgeHours=$MaximumSecurityAnalyzerAgeHours; WarningHandling=$WarningHandling }
}
