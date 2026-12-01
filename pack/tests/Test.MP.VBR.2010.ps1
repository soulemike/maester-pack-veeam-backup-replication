function Test-Vbr2010 {
    [MaesterTest(Id = 'MP.VBR.2010', Title = 'Expected jobs meet day-based retention policy', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html', Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Partial:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Partial:vbr-nist80053r5-evidence:CP-9', 'ControlEvidence:vbr-nist800209-evidence:storage-data-protection', 'Framework:800-209', 'FrameworkVersion:800-209:Final; October 2020; not the 2026 Revision 1 draft', 'Alignment:Partial:vbr-nist800209-evidence:storage-data-protection'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.MinimumRetentionDays')][ValidateRange(1,9999)][int]$MinimumRetentionDays = 14,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '2010' @{ ExpectedJobIds = $ExpectedJobIds; MinimumRetentionDays = $MinimumRetentionDays; ScopeMode = $ScopeMode }
}
