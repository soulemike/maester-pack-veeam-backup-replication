param([Parameter(Mandatory)][string]$ConfigBase64,[ValidateSet('OPEN','CLEAN','CHECK')][string]$Action='OPEN')
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
function StopLab($code){throw ('Lab.ApiSsh.'+$code)}
function Journal($value){
    $text=$value|ConvertTo-Json -Compress -Depth 8
    $tmp=Join-Path $folder 'journal.tmp'
    [IO.File]::WriteAllText($tmp,$text)
    $path=Join-Path $folder 'journal.json'
    if([IO.File]::Exists($path)){[IO.File]::Replace($tmp,$path,[NullString]::Value)}else{[IO.File]::Move($tmp,$path)}
}
function AssertAcl($path){
    if(-not(Test-Path -LiteralPath $path)){return}
    $acl=Get-Acl -LiteralPath $path
    if(-not $acl.AreAccessRulesProtected){StopLab 'AclInheritance'}
    $ok=@('S-1-5-18','S-1-5-32-544')
    $owner=$acl.GetOwner([Security.Principal.SecurityIdentifier]).Value
    if($owner -notin $ok){StopLab 'AclOwner'}
    foreach($rule in $acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){
        if($rule.IdentityReference.Value -notin $ok -or $rule.AccessControlType -ne 'Allow' -or $rule.IsInherited){StopLab 'AclForeign'}
    }
}
function RuleIdentity($rule){
    if(-not $rule -or @($rule).Count -ne 1){return $false}
    $port=$rule|Get-NetFirewallPortFilter
    $address=$rule|Get-NetFirewallAddressFilter
    return ($rule.Direction -eq 'Inbound' -and $rule.Action -eq 'Allow' -and $rule.Enabled -eq 'True' -and
        $rule.Profile -eq 'Any' -and $rule.Description -ceq ('api-baseline-'+$c.taskId+'-'+$c.nonce) -and
        $port.Protocol -in @('TCP',6) -and [string]$port.LocalPort -eq '22' -and
        [string]$address.RemoteAddress -in @($c.controllerIp,$c.controllerIp+'/32') -and
        [string]$address.LocalAddress -in @($c.privateIp,$c.privateIp+'/32'))
}
function PrivateAddress($text){
    $parts=$text -split '/';$address=$null
    if(-not [Net.IPAddress]::TryParse($parts[0],[ref]$address) -or $address.AddressFamily -ne 'InterNetwork'){return $false}
    $prefix=if($parts.Count -eq 1){32}else{0}
    if($parts.Count -gt 1 -and -not [int]::TryParse($parts[1],[ref]$prefix)){return $false}
    if($prefix -lt 0 -or $prefix -gt 32){return $false}
    $bytes=$address.GetAddressBytes()
    return (($bytes[0] -eq 10 -and $prefix -ge 8) -or ($bytes[0] -eq 172 -and $bytes[1] -ge 16 -and $bytes[1] -le 31 -and $prefix -ge 12) -or ($bytes[0] -eq 192 -and $bytes[1] -eq 168 -and $prefix -ge 16))
}
function Clean {
    if(-not [IO.Directory]::Exists($folder)){
        [Console]::Out.WriteLine((@{action='CLEAN';taskId=$c.taskId;runId=$c.runId;hostName=$env:COMPUTERNAME;nonce=$c.nonce;secretsAbsent=$true;keysAbsent=$true;fwAbsent=$true;noChanges=$true}|ConvertTo-Json -Compress))
        return
    }
    $path=Join-Path $folder 'journal.json'
    if(-not(Test-Path -LiteralPath $path)){StopLab 'JournalMissing'}
    $j=Get-Content -LiteralPath $path -Raw|ConvertFrom-Json
    if($j.taskId -cne $c.taskId -or $j.nonce -cne $c.nonce -or $j.runId -cne $c.runId -or $j.hostName -ine $c.hostName){StopLab 'JournalIdentity'}
    if($j.bridgePid){
        $process=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$j.bridgePid) -ErrorAction SilentlyContinue
        if($process){
            $started=$process.CreationDate.ToUniversalTime().ToString('o')
            # A different creation time proves the recorded bridge has exited
            # and Windows has reused its PID. Never stop that foreign process.
            if($started -cne $j.bridgeStartedUtc){$process=$null}
        }
        if($process){
            if($process.ExecutablePath -ine 'C:\mpvbrstage\pwsh\pwsh.exe' -or
                $process.CommandLine -notlike ('*'+$folder+'*') -or $process.ProcessId -eq $PID){StopLab 'BridgeIdentity'}
            Stop-Process -Id $process.ProcessId -Force
            $until=[DateTimeOffset]::UtcNow.AddSeconds(15)
            do{
                $remaining=Get-CimInstance Win32_Process -Filter ('ProcessId='+[int]$j.bridgePid) -ErrorAction SilentlyContinue
                if(-not $remaining -or $remaining.CreationDate.ToUniversalTime().ToString('o') -cne $j.bridgeStartedUtc){break}
                Start-Sleep -Milliseconds 500
            }while([DateTimeOffset]::UtcNow -lt $until)
            if($remaining -and $remaining.CreationDate.ToUniversalTime().ToString('o') -ceq $j.bridgeStartedUtc){StopLab 'BridgeRemaining'}
        }
    }
    foreach($name in @('credential-cipher.txt','protected-key.bin')){
        $item=Join-Path $folder $name
        if(Test-Path -LiteralPath $item){[IO.File]::Delete($item)}
        if(Test-Path -LiteralPath $item){StopLab 'SecretRemaining'}
    }
    $rule=Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
    if($rule){if(-not(RuleIdentity $rule)){StopLab 'RuleIdentity'};Remove-NetFirewallRule -Name $ruleName}
    if(Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue){StopLab 'RuleRemaining'}
    if($j.keysFileExisted -eq $true -and -not(Test-Path -LiteralPath $keys)){StopLab 'ForeignKeysMissing'}
    if(Test-Path -LiteralPath $keys){
        AssertAcl $keys
        $text=[IO.File]::ReadAllText($keys,[Text.UTF8Encoding]::new($false,$true))
        $lines=@($text -split '(?<=\n)')
        $keyMatches=@($lines|Where-Object{$_.TrimEnd("`r","`n") -ceq $c.publicKey})
        if($keyMatches.Count -gt 1){StopLab 'KeyDuplicate'}
        if($keyMatches.Count -eq 1){$text=(@($lines|Where-Object{$_.TrimEnd("`r","`n") -cne $c.publicKey}) -join '');[IO.File]::WriteAllText($keys,$text,[Text.UTF8Encoding]::new($false))}
        if($j.keysFileExisted -eq $false -and [IO.File]::ReadAllText($keys).Length -eq 0){[IO.File]::Delete($keys)}
        if((Test-Path -LiteralPath $keys) -and ([IO.File]::ReadAllText($keys) -split '\r?\n' -ccontains $c.publicKey)){StopLab 'KeyRemaining'}
    }
    if($Action -ceq 'CHECK'){
        [Console]::Out.WriteLine((@{action='CHECK';taskId=$c.taskId;runId=$c.runId;hostName=$env:COMPUTERNAME;nonce=$c.nonce;preflightValid=$true}|ConvertTo-Json -Compress))
        exit 0
    }
    $j.state='CLEAN';Journal $j
    # A service we started is restored only after the cleanup receipt is persisted.
    [Console]::Out.WriteLine((@{action='CLEAN';taskId=$c.taskId;runId=$c.runId;hostName=$env:COMPUTERNAME;nonce=$c.nonce;secretsAbsent=$true;keysAbsent=$true;fwAbsent=$true}|ConvertTo-Json -Compress))
    [Console]::Out.Flush()
    if($j.startedSshd -eq $true){Stop-Service -Name sshd -ErrorAction Stop}
}
try{
    $bootstrapUntil=[DateTimeOffset]::UtcNow.AddSeconds(120)
    if($ConfigBase64.Length -gt 8192 -or $ConfigBase64 -notmatch '^[A-Za-z0-9+/=]+$'){StopLab 'Input'}
    $c=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($ConfigBase64))|ConvertFrom-Json
    if($c.taskId -cnotmatch '^[a-f0-9]{16}$' -or $c.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $c.runId -cnotmatch '^[a-f0-9]{32}$' -or $c.hostName -cnotmatch '^mpvbr-s[a-f0-9]{8}$' -or
        $c.controllerIp -notmatch '^(?:\d{1,3}\.){3}\d{1,3}$' -or $c.privateIp -notmatch '^(?:\d{1,3}\.){3}\d{1,3}$' -or
        $c.publicKey -cnotmatch ('^ssh-ed25519 [A-Za-z0-9+/]+={0,2} api-baseline-'+$c.taskId+'-'+$c.nonce+'$')){StopLab 'Input'}
    $owner=Get-Content -LiteralPath 'C:/mpvbrstage/owner.json' -Raw|ConvertFrom-Json
    if($owner.RunId -cne $c.runId -or $owner.Purpose -cne 'Vbr' -or $env:COMPUTERNAME -ine $c.hostName){StopLab 'Owner'}
    $folder='C:/mpvbrstage/api-baseline-'+$c.taskId
    $keys='C:/ProgramData/ssh/administrators_authorized_keys';$ruleName='api-baseline-'+$c.taskId
    if($Action -eq 'CLEAN'){& 'Clean';exit 0}
    if(Test-Path -LiteralPath $folder){StopLab 'Replay'}
    $service=Get-CimInstance Win32_Service -Filter "Name='sshd'"
    if(-not $service -or $service.StartMode -eq 'Disabled'){StopLab 'SshdUnavailable'}
    $servicePath=[regex]::Match([string]$service.PathName,'^"?([A-Za-z]:\\[^\"]*sshd\.exe)"?$')
    if(-not $servicePath.Success){StopLab 'SshdUnavailable'}
    $exe=$servicePath.Groups[1].Value;if(-not(Test-Path -LiteralPath $exe -PathType Leaf)){StopLab 'SshdPath'}
    $admin=Get-LocalUser -Name 'opvbradmin' -ErrorAction Stop
    $members=Get-LocalGroupMember -SID 'S-1-5-32-544' -ErrorAction Stop
    if($admin.Enabled -ne $true -or $admin.SID.Value -notin @($members|ForEach-Object{$_.SID.Value})){StopLab 'AdminRole'}
    $existing=Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
    if($existing){StopLab 'RuleCollision'}
    foreach($rule in @(Get-NetFirewallRule -Direction Inbound -Enabled True -Action Allow -ErrorAction Stop)){
        $port=$rule|Get-NetFirewallPortFilter
        if($port.Protocol -notin @('TCP','Any',6,256)){continue}
        $allowsSsh=$false
        foreach($p in @($port.LocalPort)){
            if([string]$p -in @('22','Any','*')){$allowsSsh=$true}
            elseif([string]$p -match '^(\d+)-(\d+)$' -and [int]$Matches[1] -le 22 -and [int]$Matches[2] -ge 22){$allowsSsh=$true}
        }
        if(-not $allowsSsh){continue}
        $address=$rule|Get-NetFirewallAddressFilter
        foreach($source in @($address.RemoteAddress)){
            if([string]$source -notin @($c.controllerIp,$c.controllerIp+'/32','LocalSubnet') -and -not(PrivateAddress ([string]$source)) -and $c.acceptExistingGuestFirewall -ne $true){StopLab 'ExistingExposure'}
        }
    }
    $config=& $exe -T -C ('user=opvbradmin,host='+$c.controllerIp+',addr='+$c.controllerIp+',laddr='+$c.privateIp+',lport=22') 2>$null
    if($LASTEXITCODE -ne 0){StopLab 'EffectiveConfig'}
    $values=@{};$hostkeys=@();foreach($line in $config){$pair=$line -split '\s+',2;if($pair.Count -eq 2){if($pair[0] -ieq 'hostkey'){$hostkeys+=@($pair[1])}else{$values[$pair[0]]=$pair[1]}}}
    if($values.passwordauthentication -ne 'no' -or ($values.authenticationmethods -ne 'publickey' -and $values.kbdinteractiveauthentication -ne 'no') -or
        $values.permitemptypasswords -ne 'no' -or $values.pubkeyauthentication -ne 'yes' -or
        $values.authenticationmethods -notin @('any','publickey')){StopLab 'AuthPolicy'}
    $effectiveKeys=$values.authorizedkeysfile.Replace('__PROGRAMDATA__',$env:ProgramData).Replace('\','/')
    if($effectiveKeys -ine $keys.Replace('\','/')){StopLab 'AuthPolicy'}
    $hostkey=@($hostkeys|ForEach-Object{$_.Replace('__PROGRAMDATA__',$env:ProgramData).Replace('\','/')}|Where-Object{$_ -ieq ($env:ProgramData.Replace('\','/')+'/ssh/ssh_host_ed25519_key')})
    if($hostkey.Count -ne 1){StopLab 'HostKeyPolicy'}
    $hostPath=$hostkey[0]+'.pub'
    $hostLine=([IO.File]::ReadAllText($hostPath)).Trim()
    if($hostLine -cnotmatch '^ssh-ed25519 [A-Za-z0-9+/]+={0,2}( .*)?$'){StopLab 'HostKeyInvalid'}
    $shell='cmd.exe';$option='/c'
    $shellKey='HKLM:/SOFTWARE/OpenSSH'
    $settings=Get-ItemProperty -LiteralPath $shellKey -ErrorAction SilentlyContinue
    if($settings.DefaultShell){$shell=[string]$settings.DefaultShell}
    if($settings.DefaultShellCommandOption){$option=[string]$settings.DefaultShellCommandOption}
    if($shell -notmatch '(?i)(^|\\)(cmd|powershell|pwsh)\.exe$' -or $option -notin @('/c','-c')){StopLab 'ShellPolicy'}
    if(Test-Path -LiteralPath $keys){
        AssertAcl $keys
        $keyBytes=[IO.File]::ReadAllBytes($keys)
        if($keyBytes.Length -ge 3 -and $keyBytes[0] -eq 239 -and $keyBytes[1] -eq 187 -and $keyBytes[2] -eq 191){StopLab 'KeyEncoding'}
        if(([IO.File]::ReadAllText($keys)) -split '\r?\n' -ccontains $c.publicKey){StopLab 'KeyReplay'}
    }
    if([DateTimeOffset]::UtcNow -ge $bootstrapUntil){StopLab 'BootstrapDeadline'}
    [IO.Directory]::CreateDirectory($folder)|Out-Null
    $acl=Get-Acl -LiteralPath $folder;$acl.SetAccessRuleProtection($true,$false)
    foreach($rule in @($acl.Access)){$acl.RemoveAccessRuleAll($rule)}
    foreach($sid in @('S-1-5-18','S-1-5-32-544')){
        $account=[Security.Principal.SecurityIdentifier]::new($sid)
        $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','ContainerInherit,ObjectInherit','None','Allow'))
    };$acl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'));Set-Acl -LiteralPath $folder -AclObject $acl;AssertAcl $folder
    $j=@{taskId=$c.taskId;runId=$c.runId;hostName=$c.hostName;nonce=$c.nonce;state='OPENING';keysFileExisted=(Test-Path -LiteralPath $keys);startedSshd=$false;bridgePid=$null;bridgeStartedUtc=$null;bridgePath=$null}
    Journal $j
    if(-not $j.keysFileExisted){
        [IO.File]::WriteAllText($keys,'',[Text.Encoding]::ASCII)
        $newAcl=Get-Acl -LiteralPath $keys
        $newAcl.SetAccessRuleProtection($true,$false)
        foreach($rule in @($newAcl.Access)){$newAcl.RemoveAccessRuleAll($rule)}
        foreach($sid in @('S-1-5-18','S-1-5-32-544')){
            $account=[Security.Principal.SecurityIdentifier]::new($sid)
            $newAcl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new($account,'FullControl','Allow'))
        }
        $newAcl.SetOwner([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))
        Set-Acl -LiteralPath $keys -AclObject $newAcl
    }
    AssertAcl $keys
    $bytes=[IO.File]::ReadAllBytes($keys)
    $separator=if($bytes.Length -gt 0 -and $bytes[$bytes.Length-1] -ne 10){"`r`n"}else{''}
    [IO.File]::AppendAllText($keys,$separator+$c.publicKey+"`r`n",[Text.Encoding]::ASCII)
    $j.state='KEY_ADDED';Journal $j
    New-NetFirewallRule -Name $ruleName -DisplayName $ruleName -Description ('api-baseline-'+$c.taskId+'-'+$c.nonce) -Direction Inbound -Action Allow -Enabled True -Profile Any -Protocol TCP -LocalPort 22 -LocalAddress ($c.privateIp+'/32') -RemoteAddress ($c.controllerIp+'/32')|Out-Null
    $j.state='FIREWALL_ADDED';Journal $j
    if(-not(RuleIdentity (Get-NetFirewallRule -Name $ruleName))){StopLab 'RuleVerification'}
    if($service.State -ne 'Running'){$j.startedSshd=$true;Journal $j;Start-Service -Name sshd}
    if((Get-Service -Name sshd).Status -ne 'Running'){StopLab 'SshdNotRunning'}
    if([DateTimeOffset]::UtcNow -ge $bootstrapUntil){StopLab 'BootstrapDeadline'}
    $j.state='OPEN';Journal $j
    [Console]::Out.WriteLine((@{action='OPEN';taskId=$c.taskId;runId=$c.runId;hostName=$env:COMPUTERNAME;nonce=$c.nonce;hostKey=$hostLine;defaultShell=$shell;commandOption=$option;serviceInitial=$service.State;journalState=$j.state}|ConvertTo-Json -Compress))
}catch{
    $code=if($_.Exception.Message -cmatch '^Lab\.ApiSsh\.[A-Za-z0-9.]+$'){$_.Exception.Message}else{'Lab.ApiSsh.GuestFailed'}
    [Console]::Out.WriteLine((@{action=$Action;state='FAILED';code=$code}|ConvertTo-Json -Compress));exit 1
}
