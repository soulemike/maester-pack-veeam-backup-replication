function Test-Vbr2003 {
    [MaesterTest(Id = 'MP.VBR.2003', Title = 'Configuration backup schedule meets policy', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9', 'nist-sp-1339:ot-regular-backups'), Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'Applicability:OT-conditional'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.RequiredConfigurationBackupDays')]
        [ValidateCount(1,7)][ValidateSet('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')]
        [string[]]$RequiredConfigurationBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'))
    Invoke-VbrNativeControl '2003' @{ RequiredConfigurationBackupDays = $RequiredConfigurationBackupDays }
}
