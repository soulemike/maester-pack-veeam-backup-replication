function Test-Vbr3004 {
    [MaesterTest(Id = 'MP.VBR.3004', Title = 'Expected repositories meet both free-space thresholds', Product = 'Veeam Backup & Replication', Feature = 'Repositories', Area = 'Operations', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/backup_repo_edit.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedRepositoryIds')][string[]]$ExpectedRepositoryIds = @(),
        [MaesterParameter(Setting = 'VBR.MinimumFreeSpacePercent')][ValidateRange(1,99)][int]$MinimumFreeSpacePercent = 15,
        [MaesterParameter(Setting = 'VBR.MinimumFreeSpaceGB')][ValidateRange(1,1000000)][int]$MinimumFreeSpaceGB = 20,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '3004' @{ ExpectedRepositoryIds = $ExpectedRepositoryIds; MinimumFreeSpacePercent = $MinimumFreeSpacePercent; MinimumFreeSpaceGB = $MinimumFreeSpaceGB; ScopeMode = $ScopeMode }
}
