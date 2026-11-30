function Test-Vbr4011 {
    [MaesterTest(Id = 'MP.VBR.4011', Title = 'Selected application jobs have application-aware processing enabled', Product = 'Veeam Backup & Replication', Feature = 'Guest processing', Area = 'Security', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_vss_general.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ClassifiedApplicationJobIds')][string[]]$ClassifiedApplicationJobIds = @())
    Invoke-VbrNativeControl '4011' @{ ExpectedJobIds = $ExpectedJobIds; ClassifiedApplicationJobIds = $ClassifiedApplicationJobIds }
}
