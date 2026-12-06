function Test-Vbr3006 {
    [MaesterTest(Id = 'MP.VBR.3006', Title = 'Expected protected objects have enough listed correlated restore points', Product = 'Veeam Backup & Replication', Feature = 'Restore points', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9'), Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:EvidenceContribution'))]
    [CmdletBinding()]
    param(
        [MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ExpectedProtectedObjectIds')][string[]]$ExpectedProtectedObjectIds = @(),
        [MaesterParameter(Setting = 'VBR.MinimumAvailableRestorePoints')][ValidateRange(1,9999)][int]$MinimumAvailableRestorePoints = 14,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All'
    )
    Invoke-VbrNativeControl '3006' @{ ExpectedJobIds=$ExpectedJobIds; ExpectedProtectedObjectIds=$ExpectedProtectedObjectIds; MinimumAvailableRestorePoints=$MinimumAvailableRestorePoints; ScopeMode=$ScopeMode }
}
