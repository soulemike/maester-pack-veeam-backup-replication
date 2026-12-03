function Test-Vbr2012 {
    [MaesterTest(Id = 'MP.VBR.2012', Title = 'Expected jobs have enabled schedules that meet policy', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_schedule.html', Control = ('vbr-csf2-evidence:PR.DS-11', 'vbr-nist80053r5-evidence:CP-9', 'vbr-nist1339-evidence:ot-regular-backups'), Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Partial:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Partial:vbr-nist80053r5-evidence:CP-9', 'ControlEvidence:vbr-nist1339-evidence:ot-regular-backups', 'Framework:1339', 'FrameworkVersion:1339:Final; 2026-06-17', 'Applicability:OT-conditional', 'Alignment:Partial:vbr-nist1339-evidence:ot-regular-backups'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.RequiredJobBackupDays')]
        [ValidateCount(1,7)][ValidateSet('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')]
        [string[]]$RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '2012' @{ ExpectedJobIds = $ExpectedJobIds; RequiredJobBackupDays = $RequiredJobBackupDays; ScopeMode = $ScopeMode }
}
