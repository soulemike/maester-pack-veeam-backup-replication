function Test-Vbr4010 {
    [MaesterTest(Id = 'MP.VBR.4010', Title = 'Expected managed backup jobs have encryption enabled', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_advanced_storage.html', Control = ('vbr-csf2-evidence:PR.DS-11', 'vbr-nist80053r5-evidence:CP-9(8)'), Tag = ('VBR', 'Area:Security', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Partial:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9(8)', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Partial:vbr-nist80053r5-evidence:CP-9(8)'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '4010' @{ ExpectedJobIds = $ExpectedJobIds; ScopeMode = $ScopeMode }
}
