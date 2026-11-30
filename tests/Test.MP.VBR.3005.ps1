function Test-Vbr3005 {
    [MaesterTest(Id = 'MP.VBR.3005', Title = 'Configuration backup last success is recent', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.MaximumConfigurationBackupAgeHours')]
        [ValidateRange(1,8760)][int]$MaximumConfigurationBackupAgeHours = 48)
    Invoke-VbrNativeControl '3005' @{ MaximumConfigurationBackupAgeHours = $MaximumConfigurationBackupAgeHours }
}
