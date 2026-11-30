function Test-Vbr2002 {
    [MaesterTest(Id = 'MP.VBR.2002', Title = 'Configuration backup retention meets policy', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.MinimumConfigurationBackupRestorePoints')]
        [ValidateRange(1,9999)][int]$MinimumConfigurationBackupRestorePoints = 14)
    Invoke-VbrNativeControl '2002' @{ MinimumConfigurationBackupRestorePoints = $MinimumConfigurationBackupRestorePoints }
}
