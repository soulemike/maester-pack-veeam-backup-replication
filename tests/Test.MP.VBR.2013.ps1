function Test-Vbr2013 {
    [MaesterTest(Id = 'MP.VBR.2013', Title = 'Expected jobs have backup health checks enabled', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_maintain.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @())
    Invoke-VbrNativeControl '2013' @{ ExpectedJobIds = $ExpectedJobIds }
}
