function Test-Vbr1002 {
    [MaesterTest(Id = 'MP.VBR.1002', Title = 'Expected repositories are online and current', Product = 'Veeam Backup & Replication', Feature = 'Repositories', Area = 'Implementation', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/backup_repo_edit.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Implementation', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedRepositoryIds')][string[]]$ExpectedRepositoryIds = @(),
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '1002' @{ ExpectedRepositoryIds = $ExpectedRepositoryIds; ScopeMode = $ScopeMode }
}
