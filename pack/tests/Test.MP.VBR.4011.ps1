function Test-Vbr4011 {
    [MaesterTest(Id = 'MP.VBR.4011', Title = 'Selected application jobs have application-aware processing enabled', Product = 'Veeam Backup & Replication', Feature = 'Guest processing', Area = 'Security', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_job_vss_general.html', Tag = ('VBR', 'Area:Security', 'Evidence:Configuration', 'Alignment:EvidenceContribution', 'ControlEvidence:vbr-csf2-evidence:PR.DS-11', 'Framework:csf', 'FrameworkVersion:csf:2.0; final 2024-02-26', 'Alignment:Supporting:vbr-csf2-evidence:PR.DS-11', 'ControlEvidence:vbr-nist80053r5-evidence:CP-9', 'Framework:800-53', 'FrameworkVersion:800-53:Revision 5; control catalog Release 5.2.0', 'Alignment:Supporting:vbr-nist80053r5-evidence:CP-9'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ClassifiedApplicationJobIds')][string[]]$ClassifiedApplicationJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '4011' @{ ExpectedJobIds = $ExpectedJobIds; ClassifiedApplicationJobIds = $ClassifiedApplicationJobIds; ScopeMode = $ScopeMode }
}
