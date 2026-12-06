function Test-Vbr4010 {
    [MaesterTest(Id = 'MP.VBR.4010', Title = 'Expected managed backup jobs have encryption enabled', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_storage.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9(8)'), Tag = ('VBR', 'Area:Security', 'Evidence:Configuration', 'Alignment:EvidenceContribution'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '4010' @{ ExpectedJobIds = $ExpectedJobIds; ScopeMode = $ScopeMode }
}
