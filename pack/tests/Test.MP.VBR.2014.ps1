function Test-Vbr2014 {
    [MaesterTest(Id = 'MP.VBR.2014', Title = 'Hypervisor jobs prefer tag-based inclusion over explicit VM selection', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.PreferredVmwareAssignment')][ValidateSet('Unconfigured','Tags', IgnoreCase = $false)][string]$PreferredVmwareAssignment = 'Unconfigured',
        [MaesterParameter(Setting = 'VBR.PreferredHypervisorAssignment')][ValidateSet('','Unconfigured','Tags', IgnoreCase = $false)][string]$PreferredHypervisorAssignment = '',
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '2014' @{ ExpectedJobIds = $ExpectedJobIds; PreferredVmwareAssignment = $PreferredVmwareAssignment; PreferredHypervisorAssignment = $PreferredHypervisorAssignment; ScopeMode = $ScopeMode }
}
