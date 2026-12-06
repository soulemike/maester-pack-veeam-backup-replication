function Test-Vbr2016 {
    [MaesterTest(Id = 'MP.VBR.2016', Title = 'Designated catch-all job is enabled and meets minimum configured protection', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.CatchAllJobId')][string]$CatchAllJobId = '',
        [MaesterParameter(Setting = 'VBR.CatchAllJobName')][string]$CatchAllJobName = '',
        [MaesterParameter(Setting = 'VBR.MinimumRetentionDays')][int]$MinimumRetentionDays = 14,
        [MaesterParameter(Setting = 'VBR.RequiredJobBackupDays')][string[]]$RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    Invoke-VbrNativeControl '2016' @{ CatchAllJobId = $CatchAllJobId; CatchAllJobName = $CatchAllJobName;
        MinimumRetentionDays = $MinimumRetentionDays; RequiredJobBackupDays = $RequiredJobBackupDays }
}
