function Test-Vbr2012 {
    [MaesterTest(Id = 'MP.VBR.2012', Title = 'Expected jobs have enabled schedules that meet policy', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_schedule.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.RequiredJobBackupDays')]
        [ValidateCount(1,7)][ValidateSet('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')]
        [string[]]$RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    Invoke-VbrNativeControl '2012' @{ ExpectedJobIds = $ExpectedJobIds; RequiredJobBackupDays = $RequiredJobBackupDays }
}
