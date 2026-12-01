function Test-Vbr3002 {
    [MaesterTest(Id = 'MP.VBR.3002', Title = 'Expected jobs have successful terminal backup sessions', Product = 'Veeam Backup & Replication', Feature = 'Sessions', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html', Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Supporting:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Supporting:vbr-nist80053r5-evidence:CP-9', 'ControlEvidence:vbr-nist1339-evidence:ot-regular-backups', 'Framework:1339', 'FrameworkVersion:1339:Final; 2026-06-17', 'Applicability:OT-conditional', 'Alignment:Supporting:vbr-nist1339-evidence:ot-regular-backups'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.WarningHandling')][ValidateSet('Investigate','Fail')][string]$WarningHandling = 'Investigate',
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '3002' @{ ExpectedJobIds = $ExpectedJobIds; WarningHandling = $WarningHandling; ScopeMode = $ScopeMode }
}
