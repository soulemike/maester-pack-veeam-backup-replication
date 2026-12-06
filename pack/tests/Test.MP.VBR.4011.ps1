function Test-Vbr4011 {
    [MaesterTest(Id = 'MP.VBR.4011', Title = 'Informational application-aware processing review', Product = 'Veeam Backup & Replication', Feature = 'Guest processing', Area = 'Security', Severity = 'Info', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_vss_general.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9'), Tag = ('VBR', 'Area:Security', 'Evidence:Configuration', 'Alignment:EvidenceContribution'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ClassifiedApplicationJobIds')][string[]]$ClassifiedApplicationJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '4011' @{ ExpectedJobIds = $ExpectedJobIds; ClassifiedApplicationJobIds = $ClassifiedApplicationJobIds; ScopeMode = $ScopeMode }
}
