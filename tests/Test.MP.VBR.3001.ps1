function Test-Vbr3001 {
    [MaesterTest(Id = 'MP.VBR.3001', Title = 'Expected protected objects have recent correlated restore points', Product = 'Veeam Backup & Replication', Feature = 'Restore points', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/view_backup_properties.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ExpectedProtectedObjectIds')][string[]]$ExpectedProtectedObjectIds = @(),
        [MaesterParameter(Setting = 'VBR.MaximumRestorePointAgeHours')][ValidateRange(1,8760)][int]$MaximumRestorePointAgeHours = 26)
    Invoke-VbrNativeControl '3001' @{ ExpectedJobIds = $ExpectedJobIds; ExpectedProtectedObjectIds = $ExpectedProtectedObjectIds; MaximumRestorePointAgeHours = $MaximumRestorePointAgeHours }
}
