function Test-Vbr2015 {
    [MaesterTest(Id = 'MP.VBR.2015', Title = 'Expected jobs have explicit, distinct service classes and meet class policy', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/references/vbr/13/rest/1.3-rev2/tag/Jobs', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Configuration', 'Evidence:Configuration', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.ServiceClassPolicyJson')][string]$ServiceClassPolicyJson = '',
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '2015' @{ ExpectedJobIds = $ExpectedJobIds; ServiceClassPolicyJson = $ServiceClassPolicyJson; ScopeMode = $ScopeMode }
}
