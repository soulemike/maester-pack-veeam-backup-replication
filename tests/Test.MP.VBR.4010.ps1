function Test-Vbr4010 {
    [MaesterTest(Id = 'MP.VBR.4010', Title = 'Expected managed backup jobs have encryption enabled', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_storage.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @())
    Invoke-VbrNativeControl '4010' @{ ExpectedJobIds = $ExpectedJobIds }
}
