function Test-Vbr3002 {
    [MaesterTest(Id = 'MP.VBR.3002', Title = 'Latest backup result succeeds for every enabled job', Product = 'Veeam Backup & Replication', Feature = 'Sessions', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9', 'nist-sp-1339:ot-regular-backups'), Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:EvidenceContribution', 'Applicability:OT-conditional'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.WarningHandling')][ValidateSet('Investigate','Fail')][string]$WarningHandling = 'Investigate',
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '3002' @{ ExpectedJobIds = $ExpectedJobIds; WarningHandling = $WarningHandling; ScopeMode = $ScopeMode }
}
