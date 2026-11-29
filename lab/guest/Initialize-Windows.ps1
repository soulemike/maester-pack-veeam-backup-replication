# Dot-source only. Parent attests VM/resource ownership and staged pwsh hash.
# Guest independently constrains repository discovery to the one non-system LUN 0
# disk and persists its guest UniqueId; that ID is not an Azure disk-ID attestation.
function Assert-MpvbrLabPurpose {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidateSet('Vbr','Agent')][string]$Purpose,
          [Nullable[int]]$DataDiskNumber, [string]$ExpectedDataDiskUniqueId,
          [string]$VbrPrivateIp)
    if ($Purpose -eq 'Agent') {
        if ($null -ne $DataDiskNumber -or $ExpectedDataDiskUniqueId) { throw 'Lab.AgentCannotOwnRepoDisk' }
        if ($VbrPrivateIp -notmatch '^10\.([0-9]{1,3}\.){2}[0-9]{1,3}$' -or
            -not ([Net.IPAddress]::TryParse($VbrPrivateIp, [ref]$null))) { throw 'Lab.InvalidVbrPrivateIp' }
    } else {
        if ($null -eq $DataDiskNumber -or $DataDiskNumber -le 0 -or -not $ExpectedDataDiskUniqueId -or $VbrPrivateIp) {
            throw 'Lab.VbrRequiresRepoDisk'
        }
    }
}

function Assert-MpvbrLabDisk {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$DataDiskNumber, [Parameter(Mandatory)][string]$ExpectedUniqueId,
          [Parameter(Mandatory)][string]$RunId)
    $disk = Get-Disk -Number $DataDiskNumber -ErrorAction Stop
    $drive = @(Get-CimInstance Win32_DiskDrive -ErrorAction Stop | Where-Object { $_.Index -eq $DataDiskNumber })
    if ($drive.Count -ne 1 -or [int]$drive[0].SCSILogicalUnit -ne 0 -or
        $disk.IsBoot -or $disk.IsSystem -or $disk.Number -eq 0 -or
        $disk.UniqueId -cne $ExpectedUniqueId -or $disk.IsReadOnly) { throw 'Lab.InvalidDataDisk' }
    $ownerFile = 'C:\mpvbrlab\owner.json'
    if ($disk.PartitionStyle -ne 'RAW') {
        if (-not (Test-Path -LiteralPath $ownerFile -PathType Leaf)) { throw 'Lab.UnownedExistingDisk' }
        $owner = Get-Content -LiteralPath $ownerFile -Raw | ConvertFrom-Json
        $volume = Get-Volume -DriveLetter R -ErrorAction Stop
        if ($owner.RunId -cne $RunId -or $owner.DataDiskUniqueId -cne $ExpectedUniqueId -or
            $volume.FileSystemLabel -cne 'mpvbrrepo' -or $volume.FileSystem -ne 'NTFS' -or
            @(Get-Partition -DiskNumber $DataDiskNumber | Where-Object DriveLetter -EQ R).Count -ne 1) {
            throw 'Lab.UnownedExistingDisk'
        }
    } elseif (Test-Path -LiteralPath 'R:\') { throw 'Lab.DriveLetterInUse' }
    return $disk
}

function Set-MpvbrLabAcl {
    param([Parameter(Mandatory)][string]$Path, [switch]$File)
    # Never retain an explicit third-party ACE on an existing lab path.
    $allowed = @('S-1-5-32-544','S-1-5-18')
    foreach ($ace in (Get-Acl -LiteralPath $Path -ErrorAction Stop).Access) {
        $sid = $ace.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value
        if (-not $ace.IsInherited -and $sid -notin $allowed) { throw 'Lab.UnownedAcl' }
    }
    $grant = if ($File) { @('*S-1-5-32-544:F','*S-1-5-18:F') } else {
        @('*S-1-5-32-544:(OI)(CI)F','*S-1-5-18:(OI)(CI)F')
    }
    & icacls.exe $Path /inheritance:r /grant:r $grant[0] $grant[1] | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab.AclFailed' }
}

function Assert-MpvbrSingleHostFirewall {
    param([string[]]$Actual,[string]$Expected)
    $hostAddress = $Expected -replace '/32$',''
    if ($Actual.Count -ne 1 -or $Actual[0] -notin @($hostAddress,($hostAddress+'/32'))) { throw 'Lab.FirewallScopeMismatch' }
}

function Get-MpvbrWindowsBuild { [Environment]::OSVersion.Version.Build }

function Initialize-OwnedWindowsServer {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidatePattern('^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}-(?:[a-fA-F0-9]{4}-){3}[a-fA-F0-9]{12})$')][string]$RunId,
          [Parameter(Mandatory)][ValidateSet('Vbr','Agent')][string]$Purpose,
          [Parameter(Mandatory)][ValidatePattern('^mpvbr-[a-z0-9-]+$')][string]$ExpectedHostname,
          [Nullable[int]]$DataDiskNumber,
          [string]$ExpectedDataDiskUniqueId,
          [string]$VbrPrivateIp,
          [Parameter(Mandatory)][ValidatePattern('^(ssh-ed25519|ecdsa-sha2-nistp256) [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?$')][string]$AgentPublicKey,
          [Parameter(Mandatory)][ValidatePattern('^10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/[0-9]{1,2}$')][string]$PrivateSourceCidr,
          [Parameter(Mandatory)][string]$PowerShellExePath)
    Assert-MpvbrLabPurpose -Purpose $Purpose -DataDiskNumber $DataDiskNumber -ExpectedDataDiskUniqueId $ExpectedDataDiskUniqueId -VbrPrivateIp $VbrPrivateIp
    if ($env:COMPUTERNAME -ine $ExpectedHostname -or
        (Get-MpvbrWindowsBuild) -lt 20348) { throw 'Lab.NotOwnedWindowsServer2022' }
    $ownerFile = 'C:\mpvbrlab\owner.json'
    if ((Test-Path -LiteralPath 'C:\mpvbrlab') -and -not (Test-Path -LiteralPath $ownerFile -PathType Leaf)) {
        throw 'Lab.UnownedWorkspace'
    }
    if (Test-Path -LiteralPath $ownerFile) {
        $owner = Get-Content -LiteralPath $ownerFile -Raw | ConvertFrom-Json
        if ($owner.RunId -cne $RunId -or $owner.Purpose -cne $Purpose) { throw 'Lab.InvalidOwner' }
    }
    if (-not (Test-Path -LiteralPath $PowerShellExePath -PathType Leaf) -or
        [version](& $PowerShellExePath -NoProfile -Command '$PSVersionTable.PSVersion.ToString()') -lt [version]'7.4') {
        throw 'Lab.PowerShellNotStaged'
    }
    if ($Purpose -eq 'Vbr') {
        $disk = Assert-MpvbrLabDisk -DataDiskNumber ([int]$DataDiskNumber) -ExpectedUniqueId $ExpectedDataDiskUniqueId -RunId $RunId
        if ($disk.PartitionStyle -eq 'RAW') {
            if (Test-Path -LiteralPath 'C:\mpvbrlab') { throw 'Lab.UnownedWorkspace' }
            if ($disk.IsOffline) { Set-Disk -Number ([int]$DataDiskNumber) -IsOffline $false -ErrorAction Stop }
            Initialize-Disk -Number ([int]$DataDiskNumber) -PartitionStyle GPT -ErrorAction Stop | Out-Null
            $partition = New-Partition -DiskNumber ([int]$DataDiskNumber) -UseMaximumSize -DriveLetter R -ErrorAction Stop
            Format-Volume -Partition $partition -FileSystem NTFS -NewFileSystemLabel mpvbrrepo -Confirm:$false -ErrorAction Stop | Out-Null
        }
    }
    if (-not (Test-Path -LiteralPath 'C:\mpvbrlab')) {
        New-Item -ItemType Directory -Path 'C:\mpvbrlab' -ErrorAction Stop | Out-Null
    }
    $ownedPaths = if ($Purpose -eq 'Vbr') { @('C:\mpvbrlab','R:\VbrRepo') } else { @('C:\mpvbrlab') }
    foreach ($path in $ownedPaths) {
        if (-not (Test-Path -LiteralPath $path)) { New-Item -ItemType Directory -Path $path -ErrorAction Stop | Out-Null }
        Set-MpvbrLabAcl $path
    }
    if (-not (Test-Path -LiteralPath $ownerFile)) {
        @{ RunId = $RunId; Purpose = $Purpose; DataDiskUniqueId = $ExpectedDataDiskUniqueId } |
            ConvertTo-Json | Set-Content -LiteralPath $ownerFile -Encoding utf8 -ErrorAction Stop
    }
    Set-MpvbrLabAcl -Path $ownerFile -File
    # New workgroup lab NICs otherwise default to Public, which blocks the
    # deliberately Private-profile Veeam management firewall rule below.
    Get-NetConnectionProfile -ErrorAction Stop | Where-Object NetworkCategory -EQ Public |
        ForEach-Object { Set-NetConnectionProfile -InterfaceIndex $_.InterfaceIndex -NetworkCategory Private -ErrorAction Stop }
    if (-not (Get-Service sshd -ErrorAction SilentlyContinue)) { throw 'Lab.SshBootstrapRequired' }
    # Windows may create its stock sshd_config on first service start. Remove the
    # stock unrestricted inbound rule before starting the service on this lab VM.
    $rule = Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue
    if ($rule) { Disable-NetFirewallRule -InputObject $rule -ErrorAction Stop }
    Set-Service sshd -StartupType Automatic -ErrorAction Stop
    Start-Service sshd -ErrorAction Stop
    $config = Get-Content -LiteralPath 'C:\ProgramData\ssh\sshd_config' -Raw -ErrorAction Stop
    if ($config -notmatch '(?im)^Match\s+Group\s+administrators\s*$' -or
        $config -notmatch '(?im)^\s*AuthorizedKeysFile\s+__PROGRAMDATA__/ssh/administrators_authorized_keys\s*$') {
        throw 'Lab.SshdAdminConfigMismatch'
    }
    $authorized = 'C:\ProgramData\ssh\administrators_authorized_keys'
    if (Test-Path -LiteralPath $authorized) {
        $existing = @(Get-Content -LiteralPath $authorized | Where-Object { $_.Trim() })
        if ($existing.Count -ne 1 -or $existing[0] -cne $AgentPublicKey) { throw 'Lab.UnownedAuthorizedKeys' }
    } else { Set-Content -LiteralPath $authorized -Value $AgentPublicKey -Encoding ascii -ErrorAction Stop }
    Set-MpvbrLabAcl -Path $authorized -File
    $servicePath = (Get-CimInstance Win32_Service -Filter "Name='sshd'").PathName
    $binary = if ($servicePath -match '^"([^"]+\.exe)"') { $matches[1] } elseif ($servicePath -match '^(\S+\.exe)') { $matches[1] } else { throw 'Lab.SshServicePath' }
    & $binary -t
    if ($LASTEXITCODE -ne 0) { throw 'Lab.SshdConfigInvalid' }
    $name = "mpvbrlab-$RunId-ssh"
    if (-not (Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -Name $name -DisplayName $name -Direction Inbound -Action Allow -Protocol TCP -LocalPort 22 -RemoteAddress $PrivateSourceCidr -Profile Any | Out-Null
    } else {
        Assert-MpvbrSingleHostFirewall -Actual @((Get-NetFirewallRule -Name $name | Get-NetFirewallAddressFilter).RemoteAddress) -Expected $PrivateSourceCidr
    }
    if ($Purpose -eq 'Vbr') {
        $returnRule = "mpvbrlab-$RunId-agent-return"
        $returnPorts = @('10005','10006','6162','2500-3300')
        $priorReturn = Get-NetFirewallRule -Name $returnRule -ErrorAction SilentlyContinue
        if ($priorReturn) {
            Assert-MpvbrSingleHostFirewall -Actual @(($priorReturn|Get-NetFirewallAddressFilter).RemoteAddress) -Expected '10.64.30.5/32'
            Set-NetFirewallRule -Name $returnRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $returnPorts -RemoteAddress '10.64.30.5/32' -Profile Private -ErrorAction Stop | Out-Null
        } else {
            New-NetFirewallRule -Name $returnRule -DisplayName $returnRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $returnPorts -RemoteAddress '10.64.30.5/32' -Profile Private -ErrorAction Stop | Out-Null
        }
    }
    if ($Purpose -eq 'Agent') {
        # Lab workgroup Agent push only. This relaxes remote UAC for local administrators;
        # never apply to production or the VBR/controller VM. Parent limits the NSG to VBR.
        New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name LocalAccountTokenFilterPolicy -PropertyType DWord -Value 1 -Force -ErrorAction Stop | Out-Null
        # Disable Windows' potentially broad default sharing rules; allow only VBR's
        # private /32 at the guest firewall for SMB/RPC and dynamic RPC (agent push).
        Get-NetFirewallRule -Name 'FPS-*' -ErrorAction SilentlyContinue |
            Where-Object Direction -EQ Inbound | Disable-NetFirewallRule -ErrorAction Stop
        $agentRule = "mpvbrlab-$RunId-agent-management"
        $priorRule = Get-NetFirewallRule -Name $agentRule -ErrorAction SilentlyContinue
        $firewall = @{ Name = $agentRule; DisplayName = $agentRule; Direction = 'Inbound'; Action = 'Allow'; Protocol = 'TCP'
            LocalPort = @('135','139','445','6160','6162','6184-6195','49152-65535'); RemoteAddress = $VbrPrivateIp; Profile = 'Private' }
        if ($priorRule) {
            Assert-MpvbrSingleHostFirewall -Actual @(($priorRule|Get-NetFirewallAddressFilter).RemoteAddress) -Expected ($VbrPrivateIp+'/32')
            Set-NetFirewallRule -Name $agentRule -Direction Inbound -Action Allow -Protocol TCP -LocalPort $firewall.LocalPort -RemoteAddress $VbrPrivateIp -Profile Private -ErrorAction Stop | Out-Null
        }
        else { New-NetFirewallRule @firewall -ErrorAction Stop | Out-Null }
    }
    [pscustomobject]@{ RunId = $RunId; Purpose = $Purpose; Ready = $true }
}
