function Test-Vbr2011 {
    [MaesterTest(Id = 'MP.VBR.2011', Title = 'Legacy restore-point-based jobs require day-based retention', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9', 'nist-800-209:storage-data-protection'), Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'Applicability:LegacyRestorePoints'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.MinimumRestorePoints')][ValidateRange(1,9999)][int]$MinimumRestorePoints = 14,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '2011' @{ ExpectedJobIds = $ExpectedJobIds; MinimumRestorePoints = $MinimumRestorePoints; ScopeMode = $ScopeMode }
}
