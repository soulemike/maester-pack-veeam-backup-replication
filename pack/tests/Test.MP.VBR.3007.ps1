function Test-Vbr3007 {
    [MaesterTest(Id = 'MP.VBR.3007', Title = 'Expected protected objects cover explicitly required complete UTC recovery dates', Product = 'Veeam Backup & Replication', Feature = 'Restore points', Area = 'Operations', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9'), Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:EvidenceContribution'))]
    [CmdletBinding()]
    param(
        [MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ExpectedProtectedObjectIds')][string[]]$ExpectedProtectedObjectIds = @(),
        [MaesterParameter(Setting = 'VBR.RequiredRecoveryDays')][ValidateRange(0,365)][int]$RequiredRecoveryDays = 14,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All'
    )
    Invoke-VbrNativeControl '3007' @{ ExpectedJobIds=$ExpectedJobIds; ExpectedProtectedObjectIds=$ExpectedProtectedObjectIds; RequiredRecoveryDays=$RequiredRecoveryDays; ScopeMode=$ScopeMode }
}
