# Functions only: dot-sourcing this file has no guest-side effects.
function New-MpvbrInstallAnswerXml {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LicensePath,
        [Parameter(Mandatory)][bool]$EulaAccepted,
        [ValidateSet('1.1')][string]$SchemaVersion = '1.1'
    )
    if (-not $EulaAccepted) { throw 'Explicit EULA acceptance is required.' }
    if ([string]::IsNullOrWhiteSpace($LicensePath)) { throw 'A local license path is required.' }

    $document = [System.Xml.XmlDocument]::new()
    $document.AppendChild($document.CreateXmlDeclaration('1.0', 'utf-8', $null)) | Out-Null
    $root = $document.CreateElement('unattendedInstallationConfiguration')
    $root.SetAttribute('bundle','Vbr')
    $root.SetAttribute('mode','install')
    $root.SetAttribute('version',$SchemaVersion)
    $document.AppendChild($root) | Out-Null
    $products = $document.CreateElement('properties')
    $root.AppendChild($products) | Out-Null
    $properties = [ordered]@{
        ACCEPT_EULA = '1'
        ACCEPT_LICENSING_POLICY = '1'
        ACCEPT_THIRDPARTY_LICENSES = '1'
        ACCEPT_REQUIRED_SOFTWARE = '1'
        VBR_SQLSERVER_INSTALL = '1'
        VBR_SQLSERVER_ENGINE = '1'
        VBR_LICENSE_FILE = $LicensePath
        REBOOT_IF_REQUIRED = '0'
    }
    foreach ($name in $properties.Keys) {
        $property = $document.CreateElement('property')
        $property.SetAttribute('name', $name)
        $property.SetAttribute('value', [string]$properties[$name])
        $products.AppendChild($property) | Out-Null
    }
    return $document
}

function Assert-MpvbrInstallOwner {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$RunId)
    if ($RunId -notmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$' -or
        $env:COMPUTERNAME -notmatch '^mpvbr-s') { throw 'Install owner validation failed.' }
    $marker = 'C:\mpvbrstage\owner.json'
    if (-not (Test-Path -LiteralPath $marker -PathType Leaf)) { throw 'Install owner validation failed.' }
    try {
        $owner = Get-Content -LiteralPath $marker -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($owner.RunId -cne $RunId) { throw 'owner mismatch' }
    } catch { throw 'Install owner validation failed.' }
}

function Install-MpvbrLabVbr {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RunId,
        [string]$IsoPath = 'C:\mpvbrstage\vbr.iso',
        [string]$LicensePath = 'C:\mpvbrstage\license.lic',
        [Parameter(Mandatory)][datetime]$DeadlineUtc,
        [Parameter(Mandatory)][bool]$EulaAccepted
    )
    Assert-MpvbrInstallOwner -RunId $RunId
    if ([datetime]::UtcNow -ge $DeadlineUtc.ToUniversalTime()) { throw 'Install deadline exceeded.' }
    if (-not $EulaAccepted) { throw 'Explicit EULA acceptance is required.' }
    $statusPath = 'C:\mpvbrstage\install-status.json'
    if (Test-Path -LiteralPath $statusPath) {
        $prior = Get-Content $statusPath -Raw | ConvertFrom-Json
        if ($prior.RunId -cne $RunId) { throw 'Install receipt owner mismatch.' }
        if ($prior.State -eq 'Success' -and (Get-Service VeeamBackupSvc -ErrorAction SilentlyContinue)) {
            return [pscustomobject]@{ State = 'Success'; ExitCode = 0 }
        }
        if ($prior.State -in @('RestartRequired','LogoffRequired')) {
            $boot = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime()
            if ($boot -gt [datetime]::Parse($prior.CompletedUtc).ToUniversalTime() -and (Get-Service VeeamBackupSvc -ErrorAction SilentlyContinue)) {
                $prior.State = 'Success'; $prior | ConvertTo-Json -Compress | Set-Content $statusPath -Encoding UTF8
                return [pscustomobject]@{ State = 'Success'; ExitCode = 0 }
            }
            return [pscustomobject]@{ State = $prior.State; ExitCode = [int]$prior.ExitCode }
        }
    }
    if (-not (Test-Path -LiteralPath $IsoPath -PathType Leaf) -or
        -not (Test-Path -LiteralPath $LicensePath -PathType Leaf)) { throw 'Install inputs are missing.' }
    $expectedHash = '659b737bf373f23e91d5afb5defc386f5160bd6bc28dc06df4f28fbca5663eae'
    $actualHash = (Get-FileHash -LiteralPath $IsoPath -Algorithm SHA256 -ErrorAction Stop).Hash
    if ($actualHash -ine $expectedHash) { throw 'ISO SHA256 verification failed.' }
    if ([datetime]::UtcNow -ge $DeadlineUtc.ToUniversalTime()) { throw 'Install deadline exceeded.' }

    $mounted = $false
    try {
        $image = Mount-DiskImage -ImagePath $IsoPath -PassThru -ErrorAction Stop
        $mounted = $true
        $volumes = @($image | Get-Volume -ErrorAction Stop)
        if ($volumes.Count -ne 1 -or -not $volumes[0].DriveLetter) { throw 'ISO volume discovery failed.' }
        $installer = '{0}:\Setup\Silent\Veeam.Silent.Install.exe' -f $volumes[0].DriveLetter
        if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Bundled silent installer not found.' }
        $templatePath = '{0}:\Setup\Silent\AnswerFiles\VBR\VbrAnswerFile_install.xml' -f $volumes[0].DriveLetter
        [xml]$template = Get-Content -LiteralPath $templatePath -Raw -ErrorAction Stop
        $templateRoot = $template.DocumentElement
        if ($templateRoot.Name -cne 'unattendedInstallationConfiguration' -or
            $templateRoot.GetAttribute('bundle') -cne 'Vbr' -or
            $templateRoot.GetAttribute('mode') -cne 'install' -or
            $templateRoot.GetAttribute('version') -cne '1.1') { throw 'Bundled answer-file schema is unsupported.' }
        $answerPath = 'C:\mpvbrstage\vbr-answer.xml'
        (New-MpvbrInstallAnswerXml -LicensePath $LicensePath -EulaAccepted $EulaAccepted -SchemaVersion $templateRoot.GetAttribute('version')).Save($answerPath)
        if ([datetime]::UtcNow -ge $DeadlineUtc.ToUniversalTime()) { throw 'Install deadline exceeded.' }
        $process = Start-Process -FilePath $installer -ArgumentList @('/AnswerFile', ('"{0}"' -f $answerPath), '/SkipNetworkLogonErrors') -Wait -PassThru -ErrorAction Stop
        $state = switch ($process.ExitCode) {
            0 { 'Success'; break }
            3010 { 'RestartRequired'; break }
            3011 { 'LogoffRequired'; break }
            default { 'Failed' }
        }
        [pscustomobject]@{ RunId = $RunId; State = $state; ExitCode = [int]$process.ExitCode; CompletedUtc = [datetime]::UtcNow.ToString('o') } |
            ConvertTo-Json -Compress | Set-Content -LiteralPath $statusPath -Encoding UTF8 -ErrorAction Stop
        if ($state -eq 'Failed') { throw ('VBR installer failed with exit code {0}.' -f [int]$process.ExitCode) }
        return [pscustomobject]@{ State = $state; ExitCode = [int]$process.ExitCode }
    } catch {
        # Installer exceptions and logs can contain arguments; never forward their text.
        if (-not (Test-Path -LiteralPath $statusPath -PathType Leaf)) {
            [pscustomobject]@{ RunId = $RunId; State = 'Failed' } | ConvertTo-Json -Compress |
                Set-Content -LiteralPath $statusPath -Encoding UTF8 -ErrorAction SilentlyContinue
        }
        throw 'VBR installation failed; inspect the private stage status on the owned guest.'
    } finally {
        if ($mounted) { Dismount-DiskImage -ImagePath $IsoPath -ErrorAction SilentlyContinue }
    }
}
