function Test-Vbr2002 {
    [MaesterTest(Id = 'MP.VBR.2002', Title = 'Configuration backup retention meets policy', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/vbr_config_schedule.html', Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Partial:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Partial:vbr-nist80053r5-evidence:CP-9', 'ControlEvidence:vbr-nist800209-evidence:storage-data-protection', 'Framework:800-209', 'FrameworkVersion:800-209:Final; October 2020; not the 2026 Revision 1 draft', 'Alignment:Partial:vbr-nist800209-evidence:storage-data-protection'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.MinimumConfigurationBackupRestorePoints')]
        [ValidateRange(1,9999)][int]$MinimumConfigurationBackupRestorePoints = 14)
    Invoke-VbrNativeControl '2002' @{ MinimumConfigurationBackupRestorePoints = $MinimumConfigurationBackupRestorePoints }
}
