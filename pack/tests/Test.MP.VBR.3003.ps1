function Test-Vbr3003 {
    [MaesterTest(Id = 'MP.VBR.3003', Title = 'Expected jobs have no overlong running sessions', Product = 'Veeam Backup & Replication', Feature = 'Sessions', Area = 'Operations', Severity = 'Medium', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/history_statistics.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Operations', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.MaximumRunningSessionHours')][ValidateRange(1,8760)][int]$MaximumRunningSessionHours = 12,
        [MaesterParameter(Setting = 'VBR.ScopeMode')][ValidateSet('All','Explicit')][string]$ScopeMode = 'All')
    Invoke-VbrNativeControl '3003' @{ ExpectedJobIds = $ExpectedJobIds; MaximumRunningSessionHours = $MaximumRunningSessionHours; ScopeMode = $ScopeMode }
}
