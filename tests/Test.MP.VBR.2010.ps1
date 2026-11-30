function Test-Vbr2010 {
    [MaesterTest(Id = 'MP.VBR.2010', Title = 'Expected jobs meet day-based retention policy', Product = 'Veeam Backup & Replication', Feature = 'Backup jobs', Area = 'Configuration', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/agent_policy_win_target_vbr.html')]
    [CmdletBinding()]
    param([MaesterParameter(Setting = 'VBR.ExpectedJobIds')][string[]]$ExpectedJobIds = @(),
        [MaesterParameter(Setting = 'VBR.MinimumRetentionDays')][ValidateRange(1,9999)][int]$MinimumRetentionDays = 14)
    Invoke-VbrNativeControl '2010' @{ ExpectedJobIds = $ExpectedJobIds; MinimumRetentionDays = $MinimumRetentionDays }
}
