function Test-Vbr3007 {
    [MaesterTest(Id = 'MP.VBR.3007', Title = 'Expected protected objects cover explicitly required complete UTC recovery dates', Product = 'Veeam Backup & Replication', Feature = 'Restore points', Area = 'Operations', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html', Control = ('vbr-csf2-evidence:PR.DS-11', 'vbr-nist80053r5-evidence:CP-9'), Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Supporting:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Supporting:vbr-nist80053r5-evidence:CP-9'))]
    [CmdletBinding()]
    param(
        [MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ExpectedProtectedObjectIds')][string[]]$ExpectedProtectedObjectIds = @(),
        [MaesterParameter(Setting = 'VBR.RequiredRecoveryDays')][ValidateRange(0,365)][int]$RequiredRecoveryDays = 14,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All'
    )
    Invoke-VbrNativeControl '3007' @{ ExpectedJobIds=$ExpectedJobIds; ExpectedProtectedObjectIds=$ExpectedProtectedObjectIds; RequiredRecoveryDays=$RequiredRecoveryDays; ScopeMode=$ScopeMode }
}
