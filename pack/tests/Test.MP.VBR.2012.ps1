function Test-Vbr2012 {
    [MaesterTest(Id = 'MP.VBR.2012', Title = 'Expected jobs have enabled schedules that meet policy', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_schedule.html', Contributor = 'TidusandYuna', Control = ('nist-csf-2.0:PR.DS-11', 'nist-800-53-r5:CP-9', 'nist-sp-1339:ot-regular-backups'), Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'Applicability:OT-conditional'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.RequiredJobBackupDays')]
        [ValidateCount(1,7)][ValidateSet('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday')]
        [string[]]$RequiredJobBackupDays = @('Monday','Tuesday','Wednesday','Thursday','Friday','Saturday','Sunday'),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '2012' @{ ExpectedJobIds = $ExpectedJobIds; RequiredJobBackupDays = $RequiredJobBackupDays; ScopeMode = $ScopeMode }
}
