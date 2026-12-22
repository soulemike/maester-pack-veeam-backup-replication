function Test-VbrEnvironmentSummary {
    [MaesterTest(Id = 'MP.VBR.0001', Title = 'Collect VBR environment inventory', Product = 'Veeam Backup & Replication', Feature = 'Environment inventory', Area = 'Inventory', Service = 'VBR.RestApi', Contributor = 'TidusandYuna', Exclusive = $true, Tag = ('VBR', 'Inventory'))]
    [CmdletBinding()]
    param()

    try {
        $report = Get-VbrEnvironmentReport -ErrorAction Stop
        Add-MtReportAttachment -Name 'Environment Summary' -Content $report.SummaryHtml -ErrorAction Stop
        $reason = 'Inventory only — open Environment Summary in the HTML report. No control was evaluated.'
    } catch {
        $reason = 'Inventory only — Environment Summary could not be added. No control was evaluated.'
        Write-Warning 'VBR Environment Summary could not be added to the report.'
    }
    if ($report) {
        try {
            $topology = ConvertTo-VbrTopologyHtml $report.Topology $report.Relationships $report.Endpoint $report.RowLimit
            Add-MtReportAttachment -Name 'Environment Topology' -Content $topology -ErrorAction Stop
            $reason = 'Inventory only — open Environment Summary or Environment Topology in the HTML report. No control was evaluated.'
        } catch { Write-Warning 'VBR Environment Topology could not be added to the report.' }
        try {
            Add-MtReportAttachment -Name 'Architecture Workshop' -Content (ConvertTo-VbrWorkshopHtml -Report $report -ErrorAction Stop) -ErrorAction Stop
        } catch { Write-Warning 'VBR Architecture Workshop could not be added to the report.' }
    }
    Add-MtTestResultDetail -SkippedBecause Custom -SkippedCustomReason $reason -Result $reason
}
