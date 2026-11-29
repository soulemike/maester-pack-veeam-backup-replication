# Bootstrap-only, executed through Azure's authenticated VM control plane.
function Initialize-MpvbrSshStage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][ValidatePattern('^[a-f0-9]{32}$')][string]$RunId,
          [Parameter(Mandatory)][ValidatePattern('^mpvbr-[sa][a-f0-9]{8}$')][string]$ExpectedHostname,
          [Parameter(Mandatory)][ValidateSet('Vbr','Agent')][string]$Purpose,
          [Parameter(Mandatory)][ValidatePattern('^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?$')][string]$PublicKey,
          [ValidatePattern('^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( [A-Za-z0-9._@-]+)?$')][string]$PreviousOwnedPublicKey,
          [string]$ControllerIp,
          [Parameter(Mandatory)][DateTimeOffset]$DeadlineUtc)
    $ErrorActionPreference = 'Stop'
    if ($env:COMPUTERNAME -ine $ExpectedHostname -or $DeadlineUtc -le [DateTimeOffset]::UtcNow) { throw 'Lab.InvalidBootstrapOwner' }
    if ($Purpose -eq 'Agent' -and $ControllerIp) { throw 'Lab.AgentPublicSshForbidden' }
    if ($Purpose -eq 'Vbr') {
        $ip = $null
        if (-not [Net.IPAddress]::TryParse($ControllerIp,[ref]$ip) -or $ip.AddressFamily -ne 'InterNetwork') { throw 'Lab.InvalidControllerIp' }
    }
    $stage = 'C:\mpvbrstage'; $ownerPath = Join-Path $stage 'owner.json'
    if (Test-Path -LiteralPath $stage) {
        if (-not (Test-Path -LiteralPath $ownerPath) -or (Get-Content $ownerPath -Raw | ConvertFrom-Json).RunId -cne $RunId) { throw 'Lab.UnownedStage' }
    } else {
        New-Item -Path $stage -ItemType Directory | Out-Null
        @{ RunId = $RunId; Purpose = $Purpose } | ConvertTo-Json | Set-Content $ownerPath -Encoding utf8
    }
    'stage-acl' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    & icacls.exe $stage /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab.StageAclFailed' }
    'ssh-service-discovery' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    $service = Get-Service sshd -ErrorAction SilentlyContinue
    if (-not $service) {
        'ssh-package' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
        $archive = Join-Path $stage 'openssh.zip'
        if (-not (Test-Path $archive)) {
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -UseBasicParsing -Uri 'https://github.com/PowerShell/Win32-OpenSSH/releases/download/10.4.0.0p1-Preview/OpenSSH-Win64.zip' -OutFile $archive -TimeoutSec 180
        }
        if ((Get-FileHash $archive -Algorithm SHA256).Hash -ine 'b67ff8becd203502190ec42ac7787c24c2cd3325ed7700485fe7a1c83d2a7957') { throw 'Lab.OpenSshIntegrity' }
        if (-not (Test-Path (Join-Path $stage 'openssh/OpenSSH-Win64/sshd.exe'))) { Expand-Archive -LiteralPath $archive -DestinationPath (Join-Path $stage 'openssh') }
        & (Join-Path $stage 'openssh/OpenSSH-Win64/install-sshd.ps1') | Out-Null
    }
    'firewall-default' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    Get-NetFirewallRule -Name 'OpenSSH-Server-In-TCP' -ErrorAction SilentlyContinue | Disable-NetFirewallRule
    Set-Service sshd -StartupType Automatic
    Start-Service sshd
    'ssh-config' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    $configPath = 'C:\ProgramData\ssh\sshd_config'
    $config = Get-Content $configPath -Raw
    foreach ($entry in @{ PasswordAuthentication = 'no'; PubkeyAuthentication = 'yes'; AuthenticationMethods = 'publickey' }.GetEnumerator()) {
        $pattern = '(?im)^\s*#?\s*' + $entry.Key + '\s+.*$'
        if ($config -match $pattern) { $config = [regex]::Replace($config,$pattern,($entry.Key + ' ' + $entry.Value)) }
        else { $config = ($entry.Key + ' ' + $entry.Value + "`r`n") + $config }
    }
    Set-Content $configPath -Value $config -Encoding ascii
    $authorized = 'C:\ProgramData\ssh\administrators_authorized_keys'
    if (Test-Path $authorized) {
        $existing = @(Get-Content $authorized | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
        if ($existing.Count -gt 0 -and ($existing.Count -ne 1 -or $existing[0] -cnotin @($PublicKey,$PreviousOwnedPublicKey))) { throw 'Lab.UnownedSshKey' }
    }
    Set-Content $authorized -Value $PublicKey -Encoding ascii
    'key-acl' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    & icacls.exe $authorized /inheritance:r /grant:r '*S-1-5-32-544:F' '*S-1-5-18:F' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab.SshKeyAclFailed' }
    $servicePath = (Get-CimInstance Win32_Service -Filter "Name='sshd'").PathName
    $binary = if ($servicePath -match '^"([^"]+\.exe)"') { $matches[1] } elseif ($servicePath -match '^(\S+\.exe)') { $matches[1] } else { throw 'Lab.SshServicePath' }
    if ($binary -notmatch '(?i)^(C:\\Windows\\System32\\OpenSSH\\sshd.exe|C:\\mpvbrstage\\openssh\\OpenSSH-Win64\\sshd.exe)$') { throw 'Lab.UnownedSshBinary' }
    & $binary -t
    'service-restart' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    if ($LASTEXITCODE -ne 0) { throw 'Lab.SshdConfigInvalid' }
    Restart-Service sshd
    'private-firewall' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    $privateSource = if ($Purpose -eq 'Vbr') { '10.64.30.5' } else { '10.64.30.4' }
    $privateRule = "mpvbr-$RunId-private-ssh"
    & netsh.exe advfirewall firewall delete rule "name=$privateRule" | Out-Null
    & netsh.exe advfirewall firewall add rule "name=$privateRule" dir=in action=allow protocol=TCP localport=22 "remoteip=$privateSource" profile=any | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Lab.PrivateSshFirewallFailed' }
    if ($Purpose -eq 'Vbr') {
        $rule = "mpvbr-$RunId-scp"
        & netsh.exe advfirewall firewall delete rule "name=$rule" | Out-Null
        & netsh.exe advfirewall firewall add rule "name=$rule" dir=in action=allow protocol=TCP localport=22 "remoteip=$ControllerIp" profile=any | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'Lab.ControllerFirewallFailed' }
        $expiry = [DateTimeOffset]::UtcNow.AddHours(1)
        if ($expiry -gt $DeadlineUtc.AddMinutes(-10)) { $expiry = $DeadlineUtc.AddMinutes(-10) }
        $cleanup = Join-Path $stage 'Close-Scp.ps1'
        "& netsh.exe advfirewall firewall delete rule 'name=$rule'" | Set-Content $cleanup -Encoding ascii
        $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument "-NoProfile -NonInteractive -File $cleanup"
        $trigger = New-ScheduledTaskTrigger -Once -At $expiry.LocalDateTime
        Register-ScheduledTask -TaskName "mpvbr-$RunId-close-scp" -Action $action -Trigger $trigger -User SYSTEM -RunLevel Highest -Force | Out-Null
    }
    $hostKey = (Get-Content 'C:\ProgramData\ssh\ssh_host_ed25519_key.pub' -Raw).Trim()
    'complete' | Set-Content (Join-Path $stage 'bootstrap-progress.txt')
    [pscustomobject]@{ RunId = $RunId; Purpose = $Purpose; SshHostKey = $hostKey; Ready = $true } | ConvertTo-Json -Compress
}
