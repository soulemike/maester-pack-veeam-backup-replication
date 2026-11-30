function Test-Vbr4001 {
    [MaesterTest(Id = 'MP.VBR.4001', Title = 'Configuration backup encryption is enabled', Product = 'Veeam Backup & Replication', Feature = 'Configuration backup', Area = 'Security', Severity = 'High', Service = 'VBR.RestApi', HelpUrl = 'https://helpcenter.veeam.com/docs/vbr/userguide/config_backup_encrypted.html')]
    [CmdletBinding()]
    param()
    Invoke-VbrNativeControl '4001'
}
