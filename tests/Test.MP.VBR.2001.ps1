function Test-Vbr2001 {
    [MaesterTest(Id = 'MP.VBR.2001', Title = 'Configuration backup is enabled', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Configuration', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/export_vbr_config.html')]
    [CmdletBinding()]
    param()
    Invoke-VbrNativeControl '2001'
}
