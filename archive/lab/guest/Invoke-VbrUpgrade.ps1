# Approved in-place upgrade only. No rollback, restore, reinstall or VM lifecycle action.
param([Parameter(Mandatory)][string]$TaskFolder,[Parameter(Mandatory)][pscredential]$AssessmentCredential)
$TaskFolder=[IO.Path]::GetFullPath($TaskFolder)
$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue'
$mediaHash='a5d5cf16d02899c4c3294eb881368f8c7ec09e9899ab5994d1a56d2853234ee3'
$mediaLength=19515916288L
function Fail([string]$Code){throw ('Lab.Upgrade.'+$Code)}
function Small([string]$Path,[int]$Limit=65536){
    $stream=[IO.File]::Open($Path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    $reader=$null
    try{if($stream.Length -gt $Limit){Fail 'Input'};$reader=[IO.StreamReader]::new($stream,[Text.Encoding]::UTF8);return $reader.ReadToEnd()}finally{if($reader){$reader.Dispose()};$stream.Dispose()}
}
function Digest([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()}
function Save-Json([string]$Name,[object]$Value){
    $dest=Join-Path $TaskFolder $Name;$tmp=$dest+'.tmp'
    [IO.File]::WriteAllText($tmp,($Value|ConvertTo-Json -Depth 12 -Compress),[Text.UTF8Encoding]::new($false))
    [IO.File]::Move($tmp,$dest,$true)
}
function Need($Element,[string]$Name){
    $v=[Text.Json.JsonElement]::new()
    if($Element.ValueKind -ne [Text.Json.JsonValueKind]::Object -or -not $Element.TryGetProperty($Name,[ref]$v)){Fail 'Schema'}
    return $v
}
function Str($Element,[string]$Name){$v=Need $Element $Name;if($v.ValueKind -ne [Text.Json.JsonValueKind]::String){Fail 'Schema'};return $v.GetString()}
function Flag($Element,[string]$Name){$v=Need $Element $Name;if($v.ValueKind -notin @([Text.Json.JsonValueKind]::True,[Text.Json.JsonValueKind]::False)){Fail 'Schema'};return ($v.ValueKind -eq [Text.Json.JsonValueKind]::True)}
function Guid-Str([string]$Value){$g=[guid]::Empty;if(-not [guid]::TryParse($Value,[ref]$g) -or $g -eq [guid]::Empty){Fail 'Identifier'};return $g.ToString()}
function Api([string]$Method,[string]$Route){
    if(($Method -cne 'GET' -or ($Route -cnotin @('/api/v1/configBackup','/api/v1/serverInfo') -and
            $Route -cnotmatch '^/api/v1/sessions\?skip=[0-9]{1,4}&limit=200$' -and
            $Route -cnotmatch '^/api/v1/sessions/[a-f0-9-]{36}$' -and
            $Route -cnotmatch '^/api/v1/backupInfrastructure/repositories/[a-f0-9-]{36}$' -and
            $Route -cnotmatch '^/api/v1/backupInfrastructure/managedServers/[a-f0-9-]{36}$')) -and
        ($Method -cne 'POST' -or $Route -cne '/api/v1/configBackup/backup')){Fail 'Route'}
    $req=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::new($Method),[uri]($script:origin.AbsoluteUri.TrimEnd('/')+$Route))
    $res=$null;$bytes=$null;$mem=$null;$stream=$null
    try{
        $req.Headers.Add('x-api-version','1.3-rev2')
        $req.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$script:token)
        $res=$script:client.SendAsync($req,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$res.StatusCode -ne 200 -or $res.Content.Headers.ContentType.MediaType -cne 'application/json'){Fail 'ApiResponse'}
        if($res.Content.Headers.ContentLength -gt 4194304){Fail 'ResponseLimit'}
        $stream=$res.Content.ReadAsStreamAsync().GetAwaiter().GetResult();$mem=[IO.MemoryStream]::new()
        $buf=[byte[]]::new(8192)
        try{while(($n=$stream.ReadAsync($buf,0,$buf.Length).WaitAsync([timespan]::FromSeconds(25)).GetAwaiter().GetResult()) -gt 0){
            if($mem.Length+$n -gt 4194304){Fail 'ResponseLimit'};$mem.Write($buf,0,$n)
        }}finally{[Array]::Clear($buf,0,$buf.Length)}
        $bytes=$mem.ToArray()
        $jsonStream=[IO.MemoryStream]::new($bytes,$false)
        try{return [Text.Json.JsonDocument]::Parse($jsonStream)}finally{$jsonStream.Dispose()}
    }finally{if($bytes){[Array]::Clear($bytes,0,$bytes.Length)};if($mem){$mem.Dispose()};if($stream){$stream.Dispose()};if($res){$res.Dispose()};$req.Dispose()}
}
function Login([pscredential]$Credential){
    $ptr=[IntPtr]::Zero;$password=$null;$form=$null;$req=$null;$res=$null;$doc=$null;$bytes=$null
    try{
        $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
        $password=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
        $form=[collections.generic.Dictionary[string,string]]::new()
        $form.Add('grant_type','password');$form.Add('username',$Credential.UserName);$form.Add('password',$password)
        $req=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($script:origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/token'))
        $req.Headers.Add('x-api-version','1.3-rev2');$req.Content=[Net.Http.FormUrlEncodedContent]::new($form)
        $res=$script:client.SendAsync($req,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        if([int]$res.StatusCode -ne 200 -or $res.Content.Headers.ContentLength -gt 65536){Fail 'Authentication'}
        $stream=$res.Content.ReadAsStreamAsync().GetAwaiter().GetResult();$memory=[IO.MemoryStream]::new();$buffer=[byte[]]::new(8192)
        try{
            while(($n=$stream.ReadAsync($buffer,0,$buffer.Length).WaitAsync([timespan]::FromSeconds(25)).GetAwaiter().GetResult()) -gt 0){
                if($memory.Length+$n -gt 65536){Fail 'Authentication'};$memory.Write($buffer,0,$n)
            }
            $bytes=$memory.ToArray()
        }finally{[Array]::Clear($buffer,0,$buffer.Length);$memory.Dispose();$stream.Dispose()}
        $doc=[Text.Json.JsonDocument]::Parse([ReadOnlyMemory[byte]]::new($bytes))
        $access=$doc.RootElement.GetProperty('access_token')
        if($access.ValueKind -ne [Text.Json.JsonValueKind]::String){Fail 'Authentication'}
        $script:token=$access.GetString()
        if(-not $script:token -or $script:token.Length -gt 65536){Fail 'Authentication'}
    }finally{if($doc){$doc.Dispose()};if($bytes){[Array]::Clear($bytes,0,$bytes.Length)};if($res){$res.Dispose()};if($req){$req.Dispose()};if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr)};$password=$null;$form=$null}
}
function Check-Template([string]$Path){
    $xml=[xml](Small $Path 1048576)
    $root=$xml.DocumentElement
    if($root.Name -cne 'unattendedInstallationConfiguration' -or $root.bundle -cne 'Vbr' -or $root.mode -cne 'upgrade' -or $root.version -cne '1.1'){Fail 'Template'}
    $names=@($root.properties.property|ForEach-Object{$_.name})
    $expected=@('ACCEPT_EULA','ACCEPT_LICENSING_POLICY','ACCEPT_THIRDPARTY_LICENSES','ACCEPT_REQUIRED_SOFTWARE','VBR_LICENSE_FILE','VBR_LICENSE_AUTOUPDATE','VBR_PROACTIVE_SUPPORT','VBR_SERVICE_PASSWORD','VBR_PRESERVE_SERVICE_ACCOUNT','VBR_ENTRAID_DATABASE_INSTALL','VBR_AUTO_UPGRADE','REBOOT_IF_REQUIRED')
    if($names.Count -ne $expected.Count -or @($names|Select-Object -Unique).Count -ne $expected.Count -or @($names|Where-Object{$_ -cnotin $expected}).Count -ne 0){Fail 'Template'}
    $values=[ordered]@{}
    foreach($name in $expected){$values[$name]=switch($name){
        'VBR_LICENSE_AUTOUPDATE' {if($script:options.autoUpdateEnabled){'1'}else{'0'}}
        'VBR_PROACTIVE_SUPPORT' {if($script:options.proactiveSupportEnabled){'1'}else{'0'}}
        {$_ -cin @('VBR_PRESERVE_SERVICE_ACCOUNT','ACCEPT_EULA','ACCEPT_LICENSING_POLICY','ACCEPT_THIRDPARTY_LICENSES','ACCEPT_REQUIRED_SOFTWARE')} {'1'}
        default {'0'}
    }}
    $settings=[Xml.XmlWriterSettings]::new();$settings.Indent=$true;$settings.Encoding=[Text.UTF8Encoding]::new($false)
    $writer=[Xml.XmlWriter]::Create((Join-Path $TaskFolder 'upgrade-answer.xml'),$settings)
    try{
        $writer.WriteStartDocument();$writer.WriteStartElement('unattendedInstallationConfiguration')
        foreach($a in @('bundle','mode','version')){$writer.WriteAttributeString($a,[string]$root.GetAttribute($a))}
        $writer.WriteStartElement('properties')
        foreach($pair in $values.GetEnumerator()){
            if($pair.Key -cin @('VBR_LICENSE_FILE','VBR_SERVICE_PASSWORD')){continue}
            $writer.WriteStartElement('property');$writer.WriteAttributeString('name',$pair.Key)
            $writer.WriteAttributeString('value',$pair.Value);$writer.WriteEndElement()
        }
        $writer.WriteEndElement();$writer.WriteEndElement();$writer.WriteEndDocument()
    }finally{$writer.Dispose()}
}
function Test-UpgradeActivity {
    param([object[]]$Processes,[int]$InstallerPid=0,[DateTime]$Started=[DateTime]::MinValue,[string]$IsoRoot,[string]$OwnedFolder,[int]$ObserverPid)
    $descendants=[collections.generic.HashSet[int]]::new()
    $ancestors=[collections.generic.HashSet[int]]::new();[void]$ancestors.Add($ObserverPid)
    $child=@($Processes|Where-Object {[int]$_.ProcessId -eq $ObserverPid}|Select-Object -First 1)
    while($child.Count -eq 1){
        $parent=@($Processes|Where-Object {[int]$_.ProcessId -eq [int]$child[0].ParentProcessId}|Select-Object -First 1)
        if($parent.Count -ne 1 -or -not $parent[0].CreationDate -or -not $child[0].CreationDate -or
            $parent[0].CreationDate.ToUniversalTime() -gt $child[0].CreationDate.ToUniversalTime() -or -not $ancestors.Add([int]$parent[0].ProcessId)){break}
        $child=$parent
    }
    if($InstallerPid){[void]$descendants.Add($InstallerPid)}
    do{
        $changed=$false
        foreach($p in $Processes){if($descendants.Contains([int]$p.ParentProcessId) -and $p.CreationDate -and $p.CreationDate.ToUniversalTime() -ge $Started.ToUniversalTime()){
            if($descendants.Add([int]$p.ProcessId)){$changed=$true}
        }}
    }while($changed)
    $script:lastUpgradeActivity=$null
    foreach($p in $Processes){
        if([int]$p.ProcessId -eq $ObserverPid){continue}
        if($descendants.Contains([int]$p.ProcessId) -or
            (-not $ancestors.Contains([int]$p.ProcessId) -and $IsoRoot -and $p.ExecutablePath -and $p.ExecutablePath.StartsWith($IsoRoot,[StringComparison]::OrdinalIgnoreCase)) -or
            (-not $ancestors.Contains([int]$p.ProcessId) -and $OwnedFolder -and (($p.ExecutablePath -and $p.ExecutablePath.IndexOf($OwnedFolder,[StringComparison]::OrdinalIgnoreCase) -ge 0) -or
                ($p.CommandLine -and $p.CommandLine.Replace('/','\').IndexOf($OwnedFolder.Replace('/','\'),[StringComparison]::OrdinalIgnoreCase) -ge 0))) -or
            $p.Name -match '^(?i:(msiexec|Veeam\.Silent\.Install|Setup))\.exe$'){
            $script:lastUpgradeActivity=[ordered]@{
                ProcessId=[int]$p.ProcessId;ParentProcessId=[int]$p.ParentProcessId
                Name=if($p.Name -cmatch '^[A-Za-z0-9_.-]{1,128}$'){$p.Name}else{'Unreported'}
                CreationUtc=if($p.CreationDate){$p.CreationDate.ToUniversalTime().ToString('o')}else{$null}
                ObserverAncestor=$ancestors.Contains([int]$p.ProcessId)
                InstallerDescendant=$descendants.Contains([int]$p.ProcessId)
                IsoPathMatch=[bool]($IsoRoot -and $p.ExecutablePath -and $p.ExecutablePath.StartsWith($IsoRoot,[StringComparison]::OrdinalIgnoreCase))
                OwnedPathMatch=[bool]($OwnedFolder -and $p.ExecutablePath -and $p.ExecutablePath.IndexOf($OwnedFolder,[StringComparison]::OrdinalIgnoreCase) -ge 0)
                OwnedCommandMatch=[bool]($OwnedFolder -and $p.CommandLine -and $p.CommandLine.Replace('/','\').IndexOf($OwnedFolder.Replace('/','\'),[StringComparison]::OrdinalIgnoreCase) -ge 0)
                KnownInstallerName=[bool]($p.Name -match '^(?i:(msiexec|Veeam\.Silent\.Install|Setup))\.exe$')
            }
            return $true
        }
    }
    return $false
}
function Installer-Present($WorkerReceipt=$null) {
    $pidValue=if($WorkerReceipt -and $WorkerReceipt.installerPid){[int]$WorkerReceipt.installerPid}else{0}
    $started=if($WorkerReceipt -and $WorkerReceipt.installerCreationUtc){([DateTimeOffset]$WorkerReceipt.installerCreationUtc).UtcDateTime}elseif($WorkerReceipt -and $WorkerReceipt.startedUtc){([DateTimeOffset]$WorkerReceipt.startedUtc).UtcDateTime}else{[DateTime]::MinValue}
    return Test-UpgradeActivity -Processes @(Get-CimInstance Win32_Process -ErrorAction Stop) -InstallerPid $pidValue -Started $started -IsoRoot $script:drive -OwnedFolder $TaskFolder -ObserverPid $PID
}
$state='BLOCKED';$safe=$false;$point=$false;$started=$false;$code=$null;$reason=$null
$task=$null;$journal=$null;$client=$null;$handler=$null;$origin=$null;$token=$null;$mounted=$false
$backupId=$null;$backupHash=$null;$workerPid=$null;$workerCreated=$null;$precheckHash=$null
try{
    if($TaskFolder -cnotmatch '^C:[/\\]mpvbrstage[/\\]api-baseline-[a-f0-9]{16}$'){Fail 'TaskPath'}
    $task=Small (Join-Path $TaskFolder 'task.json')|ConvertFrom-Json
    if($task.taskId -cnotmatch '^[a-f0-9]{16}$' -or $task.nonce -cnotmatch '^[a-f0-9]{32}$' -or
        $task.runId -cnotmatch '^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12})$' -or
        $TaskFolder.Replace('\','/') -cne ('C:/mpvbrstage/api-baseline-'+$task.taskId) -or
        $task.hostName -ine $env:COMPUTERNAME -or $task.operation -cne 'UpgradeExecution' -or
        $task.authorizeUpgrade -ne $true -or $task.acceptIrreversibleUpgrade -ne $true -or
        $task.authorizeAnalyzerQuiescence -ne $true -or $task.precheckSha256 -cnotmatch '^[a-f0-9]{64}$' -or
        $task.workerSha256 -cnotmatch '^[a-f0-9]{64}$'){Fail 'Authorization'}
    $owner=Small 'C:/mpvbrstage/owner.json'|ConvertFrom-Json
    if($owner.RunId -cne $task.runId -or $owner.Purpose -cne 'Vbr' -or
        -not $AssessmentCredential -or $AssessmentCredential.UserName -ine ($env:COMPUTERNAME+'\opvbradmin') -or
        -not $AssessmentCredential.Password.IsReadOnly() -or $AssessmentCredential.Password.Length -eq 0){Fail 'Identity'}
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if(-not $principal.IsInRole([Security.Principal.SecurityIdentifier]::new('S-1-5-32-544'))){Fail 'Admin'}
    $precheck=Join-Path $TaskFolder 'precheck.ps1';$worker=Join-Path $TaskFolder 'worker.ps1'
    if((Digest $precheck) -cne $task.precheckSha256 -or (Digest $worker) -cne $task.workerSha256){Fail 'StagedHash'}
    $journalPath=Join-Path $TaskFolder 'upgrade-journal.json'
    if([IO.File]::Exists($journalPath)){
        $journal=Small $journalPath|ConvertFrom-Json
        if($journal.taskId -cne $task.taskId -or $journal.runId -cne $task.runId -or $journal.nonce -cne $task.nonce){Fail 'Journal'}
        if($journal.state -cin @('LAUNCH_REQUESTED','POINT_OF_NO_RETURN')){$point=$true;$state='PENDING';Fail 'AlreadyLaunched'}
        Fail 'Replay'
    }
    $pre=[IO.File]::Exists((Join-Path $TaskFolder 'maintenance-receipt.json'))
    if($pre){Fail 'PreviousReceipt'}
    $global:LASTEXITCODE=0
    & $precheck -TaskFolder $TaskFolder -AssessmentCredential $AssessmentCredential
    if($LASTEXITCODE -ne 0 -or -not [IO.File]::Exists((Join-Path $TaskFolder 'completed.txt'))){Fail 'PrecheckFailed'}
    $receiptPath=Join-Path $TaskFolder 'maintenance-receipt.json'
    $precheckHash=Digest $receiptPath
    $proof=Small $receiptPath 1048576|ConvertFrom-Json
    if($proof.operation -cne 'UpgradePrecheck' -or $proof.taskId -cne $task.taskId -or
        $proof.runId -cne $task.runId -or $proof.nonce -cne $task.nonce -or
        $proof.state -cne 'READY' -or @($proof.blockedReasons).Count -ne 0 -or
        @($proof.checks.PSObject.Properties).Count -lt 7 -or
        @($proof.checks.PSObject.Properties|Where-Object{$_.Value -ne $true}).Count -ne 0 -or
        $proof.measurements.CurrentBuild -cne '13.1.2.57' -or
        $proof.measurements.ConfigBackupEncryptionEnabled -ne $true -or $proof.measurements.ConfigBackupEnabled -ne $true -or
        $proof.measurements.ActiveSessionCount -ne 0 -or $proof.measurements.AgentPresent -ne $true -or
        $proof.measurements.PendingReboot -ne $false -or $proof.measurements.EntraPostgresServicePresent -ne $false -or
        $proof.measurements.EntraPostgresInstallPathPresent -ne $false -or
        $proof.measurements.CFreeBytes -lt 37044092928 -or $proof.measurements.LicenseStatus -cne 'Valid' -or
        $proof.measurements.Services.VeeamBackupSvc.StartName -cne 'LocalSystem' -or
        $proof.measurements.Services.VeeamBackupRESTSvc.StartName -cne 'LocalSystem' -or
        [version]$proof.measurements.AgentVersion -lt [version]'6.3.1' -or
        $proof.measurements.AutoUpdateEnabled -isnot [bool] -or $proof.measurements.ProactiveSupportEnabled -isnot [bool]){Fail 'PrecheckNotReady'}
    $quiesce=Small (Join-Path $TaskFolder 'analyzer-quiescence.json')|ConvertFrom-Json
    $service=Get-Service -Name 'VeeamDataAnalyzerSvc' -ErrorAction Stop
    if($quiesce.taskId -cne $task.taskId -or $quiesce.nonce -cne $task.nonce -or
        $quiesce.runId -cne $task.runId -or $quiesce.name -cne 'VeeamDataAnalyzerSvc' -or
        $quiesce.initialState -cnotin @('Stopped','Running') -or
        ($quiesce.initialState -ceq 'Running' -and $quiesce.stopIssued -ne $true) -or
        $quiesce.restored -eq $true -or $service.Status -ne 'Stopped' -or
        [string]$service.StartType -cne $quiesce.startType){Fail 'AnalyzerNotQuiesced'}
    [IO.File]::Move($receiptPath,(Join-Path $TaskFolder 'precheck-receipt.json'))
    [IO.File]::Move((Join-Path $TaskFolder 'completed.txt'),(Join-Path $TaskFolder 'precheck-completed.txt'))
    $options=Small (Join-Path $TaskFolder 'upgrade-answer.json')|ConvertFrom-Json
    if($options.taskId -cne $task.taskId -or $options.runId -cne $task.runId -or
        $options.state -cne 'READY' -or $options.autoUpdateEnabled -isnot [bool] -or
        $options.proactiveSupportEnabled -isnot [bool] -or
        $options.autoUpdateEnabled -ne $proof.measurements.AutoUpdateEnabled -or
        $options.proactiveSupportEnabled -ne $proof.measurements.ProactiveSupportEnabled){Fail 'Options'}
    $pin=Small 'C:/mpvbrlab/sdk-trust.json'|ConvertFrom-Json
    $seed=Small 'C:/mpvbrlab/seed.json'|ConvertFrom-Json
    if($pin.RunId -cne $task.runId -or $seed.RunId -cne $task.runId -or
        $pin.CertificateSha256 -cne $task.certificateSha256){Fail 'Trust'}
    $cert=Get-Item -LiteralPath ('Cert:/LocalMachine/Root/'+$pin.Thumbprint) -ErrorAction Stop
    if([Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($cert.RawData)).ToLowerInvariant() -cne $task.certificateSha256){Fail 'Trust'}
    $origin=[uri]$seed.ServerUri
    if($origin.Scheme -cne 'https' -or $origin.Host -ine $env:COMPUTERNAME -or
        $origin.Port -notin @(9419,443) -or $origin.AbsolutePath -cne '/' -or
        $origin.Query -or $origin.Fragment -or $origin.UserInfo){Fail 'Origin'}
    if(-not ('VbrUpgradePinnedTlsHandler' -as [type])){Fail 'PinnedHandlerUnavailable'}
    $handler=[VbrUpgradePinnedTlsHandler]::new($task.certificateSha256)
    $client=[Net.Http.HttpClient]::new($handler,$true);$client.Timeout=[timespan]::FromSeconds(25)
    Login $AssessmentCredential
    $config=Api 'GET' '/api/v1/configBackup'
    try{
        if(-not (Flag $config.RootElement 'isEnabled') -or
            -not (Flag (Need $config.RootElement 'encryption') 'isEnabled')){Fail 'BackupEncryption'}
        $repoId=Guid-Str (Str $config.RootElement 'backupRepositoryId')
    }finally{$config.Dispose()}
    $repo=Api 'GET' ('/api/v1/backupInfrastructure/repositories/'+$repoId)
    try{
        if((Str $repo.RootElement 'type') -cne 'WinLocal'){Fail 'RepositoryType'}
        $hostId=Guid-Str (Str $repo.RootElement 'hostId')
        $repoPath=Str (Need $repo.RootElement 'repository') 'path'
    }finally{$repo.Dispose()}
    $managed=Api 'GET' ('/api/v1/backupInfrastructure/managedServers/'+$hostId)
    try{
        if((Guid-Str (Str $managed.RootElement 'id')) -cne $hostId){Fail 'RepositoryHostNotBound'}
        $managedName=Str $managed.RootElement 'name'
        if(-not ($managedName.Equals($env:COMPUTERNAME,[StringComparison]::OrdinalIgnoreCase) -or
            $managedName.StartsWith($env:COMPUTERNAME+'.',[StringComparison]::OrdinalIgnoreCase))){Fail 'RepositoryHostNotBound'}
    }finally{$managed.Dispose()}
    if($repoPath -cnotmatch '^[A-Za-z]:\\[^:*?"<>|]+$' -or $repoPath -match '\.\.|[/]'){Fail 'RepositoryPath'}
    $root=[IO.Path]::GetFullPath($repoPath).TrimEnd('\')
    if(-not $root.Equals($repoPath.TrimEnd('\'),[StringComparison]::OrdinalIgnoreCase) -or -not [IO.Directory]::Exists($root)){Fail 'RepositoryPath'}
    $repositoryDisk=Get-CimInstance Win32_LogicalDisk -Filter ("DeviceID='"+$root.Substring(0,2)+"'") -ErrorAction Stop
    if(-not $repositoryDisk -or $repositoryDisk.DriveType -ne 3){Fail 'RepositoryNotLocalFixedDisk'}
    $piece=$root
    while($piece){$item=Get-Item -LiteralPath $piece -Force -ErrorAction Stop;if($item.Attributes -band [IO.FileAttributes]::ReparsePoint){Fail 'RepositoryReparse'};$piece=[IO.Path]::GetDirectoryName($piece)}
    $requested=[DateTimeOffset]::UtcNow
    # Exactly one non-idempotent write. An ambiguous response is terminally blocked, never retried.
    $session=Api 'POST' '/api/v1/configBackup/backup'
    try{
        $backupId=Guid-Str (Str $session.RootElement 'id')
        if((Str $session.RootElement 'sessionType') -cne 'ConfigurationBackup'){Fail 'BackupSessionType'}
    }finally{$session.Dispose()}
    $deadline=[DateTimeOffset]::UtcNow.AddMinutes(10)
    do{
        $session=Api 'GET' ('/api/v1/sessions/'+$backupId)
        try{
            if((Guid-Str (Str $session.RootElement 'id')) -cne $backupId -or
                (Str $session.RootElement 'sessionType') -cne 'ConfigurationBackup'){Fail 'BackupSessionIdentity'}
            $backupState=Str $session.RootElement 'state'
            if($backupState -ceq 'Stopped'){
                $result=Need $session.RootElement 'result'
                if((Str $result 'result') -cne 'Success' -or (Flag $result 'isCanceled')){Fail 'BackupFailed'}
                break
            }
        }finally{$session.Dispose()}
        if([DateTimeOffset]::UtcNow -ge $deadline){Fail 'BackupTimeout'}
        [Threading.Thread]::Sleep(5000)
    }while($true)
    $config=Api 'GET' '/api/v1/configBackup'
    try{
        if(-not (Flag $config.RootElement 'isEnabled') -or
            -not (Flag (Need $config.RootElement 'encryption') 'isEnabled') -or
            (Guid-Str (Str $config.RootElement 'backupRepositoryId')) -cne $repoId){Fail 'BackupSettingsChanged'}
        $last=[DateTimeOffset]::Parse((Str (Need $config.RootElement 'lastSuccessfulBackup') 'lastSuccessfulTime'),[cultureinfo]::InvariantCulture)
        if($last.ToUniversalTime() -lt $requested){Fail 'BackupNotFresh'}
    }finally{$config.Dispose()}
    $backupDir=Join-Path (Join-Path $root 'VeeamConfigBackup') $env:COMPUTERNAME
    if(-not [IO.Directory]::Exists($backupDir) -or (Get-Item -LiteralPath $backupDir).Attributes -band [IO.FileAttributes]::ReparsePoint){Fail 'BackupLayoutUnknown'}
    $files=@(Get-ChildItem -LiteralPath $backupDir -File -Filter '*.bco' -ErrorAction Stop|Where-Object{
        $_.Length -gt 0 -and $_.LastWriteTimeUtc -ge $requested.UtcDateTime -and
        -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint)
    }|Sort-Object LastWriteTimeUtc -Descending)
    if($files.Count -ne 1){Fail 'BackupFileAmbiguous'}
    $dest=Join-Path $TaskFolder 'preupgrade-config.bco'
    if([IO.File]::Exists($dest)){Fail 'BackupReplay'}
    Copy-Item -LiteralPath $files[0].FullName -Destination $dest -ErrorAction Stop
    $backupHash=Digest $files[0].FullName
    if((Digest $dest) -cne $backupHash -or ([IO.FileInfo]::new($dest)).Length -ne $files[0].Length){Fail 'BackupCopy'}
    Save-Json 'upgrade-journal.json' ([ordered]@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;
        state='CONFIG_BACKUP_READY';backupSessionId=$backupId;backupSource=$files[0].FullName;
        backupSha256=$backupHash;backupCopySha256=(Digest $dest);precheckSha256=$precheckHash})
    $iso=Join-Path $TaskFolder 'upgrade.iso';$file=[IO.FileInfo]::new($iso)
    if(-not $file.Exists -or $file.Length -ne $mediaLength -or (Digest $iso) -cne $mediaHash -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)){Fail 'Media'}
    $existing=Get-DiskImage -ImagePath $iso -ErrorAction Stop
    if($existing.Attached){Fail 'MediaAlreadyMounted'}
    $image=Mount-DiskImage -ImagePath $iso -Access ReadOnly -PassThru -ErrorAction Stop
    $mounted=$true
    $volumes=@($image|Get-Volume -ErrorAction Stop)
    if($volumes.Count -ne 1 -or -not $volumes[0].DriveLetter){Fail 'MediaVolume'}
    $drive=([string]$volumes[0].DriveLetter)+':\'
    foreach($relative in @('Setup\Silent\Veeam.Silent.Install.exe','Setup\Veeam.Silent.Install.exe')){
        $exe=Join-Path $drive $relative
        $signature=Get-AuthenticodeSignature -LiteralPath $exe -ErrorAction Stop
        if($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Subject -notmatch 'O=Veeam'){Fail 'MediaSignature'}
    }
    Check-Template (Join-Path $drive 'Setup\Silent\AnswerFiles\VBR\VbrAnswerFile_upgrade.xml')
    $answerHash=Digest (Join-Path $TaskFolder 'upgrade-answer.xml')
    $skip=0;$total=-1;$seen=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    do{
        $sessions=Api 'GET' ('/api/v1/sessions?skip='+$skip+'&limit=200')
        try{
            $pagination=Need $sessions.RootElement 'pagination';$observed=(Need $pagination 'total').GetInt32();$rows=Need $sessions.RootElement 'data'
            if($observed -lt 0 -or $observed -gt 2000 -or ($total -ge 0 -and $observed -ne $total) -or $rows.ValueKind -ne [Text.Json.JsonValueKind]::Array){Fail 'SessionRecheckUnknown'}
            $total=$observed
            if($rows.GetArrayLength() -eq 0 -and $skip -lt $total){Fail 'SessionRecheckUnknown'}
            foreach($row in $rows.EnumerateArray()){
                if(-not $seen.Add((Guid-Str (Str $row 'id'))) -or (Str $row 'state') -cne 'Stopped'){Fail 'SessionRecheckActive'}
            }
            $skip+=$rows.GetArrayLength()
        }finally{$sessions.Dispose()}
    }while($skip -lt $total)
    if($seen.Count -ne $total -or (Get-Service VeeamDataAnalyzerSvc).Status -ne 'Stopped'){Fail 'SessionRecheckUnknown'}
    if(Installer-Present){Fail 'InstallerAlreadyPresent'}
    $attemptPath='C:/mpvbrstage/upgrade-13.2-attempt.json'
    if([IO.File]::Exists($attemptPath) -and $task.authorizePrerequisiteContinuation -eq $true){
        if($task.prerequisiteTaskId -cnotmatch '^[a-f0-9]{16}$'){Fail 'ContinuationScope'}
        $previous=Small $attemptPath|ConvertFrom-Json
        if($previous.taskId -cne $task.prerequisiteTaskId -or $previous.runId -cne $task.runId -or $previous.targetBuild -cne '13.2.0.193'){Fail 'ContinuationOwnership'}
        $priorFolder='C:/mpvbrstage/api-baseline-'+$task.prerequisiteTaskId
        $prior=Small (Join-Path $priorFolder 'maintenance-receipt.json')|ConvertFrom-Json
        $priorWorker=Small (Join-Path $priorFolder 'worker-receipt.json')|ConvertFrom-Json
        if($prior.taskId -cne $previous.taskId -or $prior.runId -cne $task.runId -or $prior.nonce -cne $previous.nonce -or
            $prior.installerExitCode -ne 3010 -or $prior.terminalSafeToDeallocate -ne $true -or
            $priorWorker.nonce -cne $previous.nonce -or $priorWorker.state -cne 'EXITED' -or $priorWorker.exitCode -ne 3010){Fail 'ContinuationOwnership'}
        $results=@(Get-ChildItem -LiteralPath (Join-Path $priorFolder 'upgrade-logs') -Filter 'UnattendedInstallationResult*.xml' -File)
        if($results.Count -ne 1){Fail 'ContinuationResult'}
        $result=[xml](Small $results[0].FullName)
        $events=@($result.unattendedInstallationResult.events.event)
        if(-not $events.Count -or @($events|Where-Object id -CNE '012').Count -or
            ([Diagnostics.FileVersionInfo]::GetVersionInfo('C:/Program Files/Veeam/Backup and Replication/Backup/Veeam.Backup.Service.exe')).FileVersion -cne '13.1.2.57'){Fail 'ContinuationResult'}
        [IO.File]::Move($attemptPath,(Join-Path $TaskFolder 'prior-prerequisite-attempt.json'))
    }
    $attemptStream=[IO.File]::Open($attemptPath,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
    try{$bytes=[Text.Encoding]::UTF8.GetBytes((@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;targetBuild='13.2.0.193'}|ConvertTo-Json -Compress));$attemptStream.Write($bytes,0,$bytes.Length)}finally{$attemptStream.Dispose()}
    $journal=[ordered]@{taskId=$task.taskId;runId=$task.runId;nonce=$task.nonce;
        state='POINT_OF_NO_RETURN';backupSessionId=$backupId;backupSha256=$backupHash;
        mediaSha256=$mediaHash;answerSha256=$answerHash;precheckSha256=$precheckHash;
        launchRequestedUtc=[DateTimeOffset]::UtcNow.ToString('o')}
    Save-Json 'upgrade-journal.json' $journal
    $point=$true;$state='PENDING'
    # Independent of the SSH process lifetime; no credential in command line or environment.
    $command='"'+$PSHOME+'\pwsh.exe" -NoLogo -NoProfile -NonInteractive -File "'+$worker+'" -TaskFolder "'+$TaskFolder+'"'
    $creation=Invoke-CimMethod -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine=$command;CurrentDirectory=$TaskFolder} -ErrorAction Stop
    if($creation.ReturnValue -ne 0 -or -not $creation.ProcessId){Fail 'WorkerLaunchPending'}
    $workerPid=[int]$creation.ProcessId
    $workerProcess=Get-CimInstance Win32_Process -Filter ('ProcessId='+$workerPid) -ErrorAction SilentlyContinue
    if($workerProcess){$workerCreated=$workerProcess.CreationDate.ToUniversalTime().ToString('o')}
    $journal.workerPid=$workerPid;$journal.workerCreationUtc=$workerCreated;Save-Json 'upgrade-journal.json' $journal
    $until=[DateTimeOffset]::UtcNow.AddMinutes(70);$quietSince=$null
    do{
        $workerPath=Join-Path $TaskFolder 'worker-receipt.json'
        if([IO.File]::Exists($workerPath)){
            try{$wr=Small $workerPath|ConvertFrom-Json -DateKind String}catch{if([DateTimeOffset]::UtcNow -ge $until){break};[Threading.Thread]::Sleep(1000);continue}
            if($wr.taskId -cne $task.taskId -or $wr.runId -cne $task.runId -or $wr.nonce -cne $task.nonce -or
                $wr.workerPid -ne $workerPid -or ($workerCreated -and $wr.workerCreationUtc -cne $workerCreated)){Fail 'WorkerIdentity'}
            $started=($wr.installerStarted -eq $true)
            $running=Get-CimInstance Win32_Process -Filter ('ProcessId='+$workerPid) -ErrorAction SilentlyContinue
            if($running -and $workerCreated -and $running.CreationDate.ToUniversalTime().ToString('o') -cne $workerCreated){Fail 'WorkerPidReused'}
            $activity=Installer-Present $wr
            if(-not $running -and -not $activity){if(-not $quietSince){$quietSince=[DateTimeOffset]::UtcNow}}else{$quietSince=$null}
            $quietVerified=$quietSince -and ([DateTimeOffset]::UtcNow-$quietSince).TotalSeconds -ge 60
            if($wr.state -ceq 'NOT_STARTED' -and $wr.installerStarted -eq $false -and $quietVerified){
                $state='BLOCKED';$safe=$true;$reason='Lab.Upgrade.WorkerDidNotStartInstaller';break
            }
            if($wr.state -ceq 'EXITED' -and $quietVerified){
                $code=[int]$wr.exitCode
                $state=if($code -eq 3010){'REBOOT_REQUIRED'}elseif($code -eq 0){'PENDING'}else{'FAILED'}
                if($code -eq 0){
                    $path='C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Service.exe'
                    if([IO.File]::Exists($path) -and ([Diagnostics.FileVersionInfo]::GetVersionInfo($path)).FileVersion -match '^13\.2\.0\.193(?:\.|$)'){$state='SUCCEEDED'}
                }
                $safe=($state -cne 'PENDING')
                break
            }
        }
        if([DateTimeOffset]::UtcNow -ge $until){break}
        [Threading.Thread]::Sleep(5000)
    }while($true)
}catch{
    $reason=if($_.Exception.Message -cmatch '^Lab\.Upgrade\.[A-Za-z0-9]{1,64}$'){$_.Exception.Message}else{'Lab.Upgrade.Unverified'}
    if($point){$state='PENDING';$safe=$false}else{$state='BLOCKED';$safe=$true}
}finally{
    if($client -and $token -and $origin){
        $req=$null;$res=$null
        try{$req=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Post,[uri]($origin.AbsoluteUri.TrimEnd('/')+'/api/oauth2/logout'))
            $req.Headers.Add('x-api-version','1.3-rev2');$req.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$token)
            $res=$client.SendAsync($req,[Net.Http.HttpCompletionOption]::ResponseHeadersRead).GetAwaiter().GetResult()
        }catch{}finally{if($res){$res.Dispose()};if($req){$req.Dispose()}}
    }
    if($client){$client.Dispose()}elseif($handler){$handler.Dispose()};$token=$null;$AssessmentCredential=$null
    if($mounted -and $safe){try{Dismount-DiskImage -ImagePath (Join-Path $TaskFolder 'upgrade.iso') -ErrorAction Stop}catch{$safe=$false;$state='PENDING';$reason='Lab.Upgrade.DismountUnverified'}}
    if($task -and $task.taskId -cmatch '^[a-f0-9]{16}$' -and
        $TaskFolder.Replace('\','/') -ceq ('C:/mpvbrstage/api-baseline-'+$task.taskId)){
        $final=[ordered]@{operation='UpgradeExecution';taskId=$task.taskId;runId=$task.runId;
            nonce=$task.nonce;hostName=$env:COMPUTERNAME;state=$state;terminalSafeToDeallocate=$safe;
            installerStarted=$started;pointOfNoReturn=$point;precheckSha256=$precheckHash;
             mediaSha256=if($point){$mediaHash}else{$null};backupSessionId=$backupId;
             backupSha256=$backupHash;workerPid=$workerPid;installerExitCode=$code;blockedReason=$reason;
             repositoryPath=$repoPath;repositoryDirectoryExists=($root -and [IO.Directory]::Exists($root));
             activityMatch=$script:lastUpgradeActivity}
        try{
            $old=Join-Path $TaskFolder 'maintenance-receipt.json'
            if([IO.File]::Exists($old)){
                if(-not [IO.File]::Exists((Join-Path $TaskFolder 'precheck-receipt.json'))){
                    [IO.File]::Move($old,(Join-Path $TaskFolder 'precheck-receipt.json'))
                }else{exit 1}
            }
            $old=Join-Path $TaskFolder 'completed.txt'
            if([IO.File]::Exists($old)){
                if(-not [IO.File]::Exists((Join-Path $TaskFolder 'precheck-completed.txt'))){
                    [IO.File]::Move($old,(Join-Path $TaskFolder 'precheck-completed.txt'))
                }else{exit 1}
            }
            Save-Json 'maintenance-receipt.json' $final
            [IO.File]::WriteAllText((Join-Path $TaskFolder 'completed.txt'),'OK',[Text.UTF8Encoding]::new($false))
        }catch{exit 1}
    }else{exit 1}
}
exit 0
