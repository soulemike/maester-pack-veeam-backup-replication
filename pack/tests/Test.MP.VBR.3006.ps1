function Test-Vbr3006 {
    [MaesterTest(Id = 'MP.VBR.3006', Title = 'Expected protected objects have enough listed correlated restore points', Product = 'Veeam Backup & Replication', Feature = 'Restore points', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html', Control = ('vbr-csf2-evidence:PR.DS-11', 'vbr-nist80053r5-evidence:CP-9'), Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Supporting:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Supporting:vbr-nist80053r5-evidence:CP-9'))]
    [CmdletBinding()]
    param(
        [MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ExpectedProtectedObjectIds')][string[]]$ExpectedProtectedObjectIds = @(),
        [MaesterParameter(Setting = 'VBR.MinimumAvailableRestorePoints')][ValidateRange(1,9999)][int]$MinimumAvailableRestorePoints = 14,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All'
    )
    Invoke-VbrNativeControl '3006' @{ ExpectedJobIds=$ExpectedJobIds; ExpectedProtectedObjectIds=$ExpectedProtectedObjectIds; MinimumAvailableRestorePoints=$MinimumAvailableRestorePoints; ScopeMode=$ScopeMode }
}
