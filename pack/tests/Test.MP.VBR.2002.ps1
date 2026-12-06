function Test-Vbr2002 {
    [MaesterTest(Id = 'MP.VBR.2002', Title = 'Configuration backup retention meets policy', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9', 'nist-800-209:storage-data-protection'), Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.MinimumConfigurationBackupRestorePoints')]
        [ValidateRange(1,9999)][int]$MinimumConfigurationBackupRestorePoints = 14)
    Invoke-VbrNativeControl '2002' @{ MinimumConfigurationBackupRestorePoints = $MinimumConfigurationBackupRestorePoints }
}
