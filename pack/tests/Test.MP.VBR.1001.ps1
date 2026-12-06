function Test-Vbr1001 {
    [MaesterTest(Id = 'MP.VBR.1001', Title = 'VBR build meets the approved minimum', Product = 'Veeam Backup & Replication', Feature = 'Backup server', Area = 'Implementation', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/update_vbr_windows.html', Contributor = 'TidusandYuna', Tag = ('VBR', 'Area:Implementation', 'Evidence:PointInTimeState', 'Alignment:NoDirectAlignment'))]
    [CmdletBinding()]
    param(
        [MaesterParameter(Setting = 'VBR.MinimumServerBuild')]
        [ValidatePattern('^\d+\.\d+\.\d+\.\d+$')][string]$MinimumServerBuild = '13.1.2.57'
    )
    Invoke-VbrNativeControl '1001' @{ MinimumVersion = [version]$MinimumServerBuild }
}
