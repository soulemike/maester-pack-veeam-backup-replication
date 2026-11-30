function Test-Vbr2003 {
    [MaesterTest(Id = 'MP.VBR.2003', Title = 'Configuration backup schedule meets policy', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.RequiredConfigurationBackupDays')]
        [ValidateCount(1,7)][ValidateSet('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')]
        [string[]]$RequiredConfigurationBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    Invoke-VbrNativeControl '2003' @{ RequiredConfigurationBackupDays = $RequiredConfigurationBackupDays }
}
