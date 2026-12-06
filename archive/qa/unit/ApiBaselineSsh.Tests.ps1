function InvokeVbrApiBaselineSshTests {
    Describe 'Read-only guest installer activity guard behavior' {
        BeforeAll {
            $file=Join-Path $PSScriptRoot '../../lab/guest/Test-ApiBaselineInstallerActivity.ps1'
            $tokens=$null;$errors=$null
            $ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
            if($errors.Count){throw 'Installer activity guard does not parse'}
            $outer=@($ast.EndBlock.Statements|Where-Object {$_ -is [Management.Automation.Language.TryStatementAst]})
            if($outer.Count -ne 1){throw 'Expected exactly one outer guard try body'}
            $text=$outer[0].Body.Extent.Text
            $script:installerGuardBody=[scriptblock]::Create($text.Substring(1,$text.Length-2))
            # Join-Path in the Windows guest body needs a drive name; map it only to Pester's disposable TestDrive.
            $script:fixtureDriveCreated=$null -eq (Get-PSDrive -Name C -ErrorAction SilentlyContinue)
            if($script:fixtureDriveCreated){$null=New-PSDrive -Name C -PSProvider FileSystem -Root $TestDrive -Scope Script}
            $script:taskId='a'*16;$script:nonce='b'*32;$script:runId='c'*32
            $script:taskFolder='C:/mpvbrstage/api-baseline-'+$script:taskId
            function Get-Content {
                param($LiteralPath,[switch]$Raw,$ErrorAction)
                if($LiteralPath -ceq 'C:/mpvbrstage/owner.json'){
                    return (@{RunId=$script:runId;Purpose='Vbr'}|ConvertTo-Json -Compress)
                }
                if($LiteralPath -ceq (Join-Path $script:taskFolder 'task.json')){
                    return (@{taskId=$script:taskId;runId=$script:runId;nonce=$script:nonce;hostName='fixture';controllerIp='8.8.8.8'}|ConvertTo-Json -Compress)
                }
                throw 'UnexpectedRead'
            }
            function Test-Path {
                param($LiteralPath,$PathType,$ErrorAction)
                if($LiteralPath -ceq 'HKLM:/SOFTWARE/Microsoft/Windows/CurrentVersion/Installer/InProgress'){
                    return $script:installerInProgress
                }
                if($LiteralPath -ceq (Join-Path $script:taskFolder 'upgrade.iso')){
                    return $script:mediaExists
                }
                throw 'UnexpectedPath'
            }
            function Get-Service {
                param($Name,$ErrorAction)
                if($Name -cne 'msiserver'){throw 'UnexpectedService'}
                return [pscustomobject]@{Status='Running'}
            }
            function Get-CimInstance {
                param($ClassName,$ErrorAction)
                if($ClassName -cne 'Win32_Process'){throw 'UnexpectedClass'}
                return $script:processes
            }
            function Get-ChildItem {
                param($LiteralPath,[switch]$Directory,$Filter,$ErrorAction)
                if($LiteralPath -cne 'C:/mpvbrstage' -or -not $Directory -or $Filter -cne 'api-baseline-*'){throw 'UnexpectedEnumeration'}
                return $script:folders
            }
            function Get-Item {
                param($LiteralPath,$ErrorAction)
                if($LiteralPath -cne (Join-Path $script:taskFolder 'upgrade.iso')){throw 'UnexpectedItem'}
                return [pscustomobject]@{Attributes=([IO.FileAttributes]::Normal)}
            }
            function Get-DiskImage {
                param($ImagePath,$ErrorAction)
                if($ImagePath -cne (Join-Path $script:taskFolder 'upgrade.iso')){throw 'UnscopedDiskImage'}
                $script:diskPaths.Add($ImagePath)
                return [pscustomobject]@{Attached=$script:diskAttached}
            }
            # Executing a mutation would fail the test; these stubs are never used by the read-only guard.
            function Stop-Process {throw 'UnexpectedMutation'}
            function Stop-Service {throw 'UnexpectedMutation'}
            function Dismount-DiskImage {throw 'UnexpectedMutation'}
        }
        BeforeEach {
            $script:savedComputerName=$env:COMPUTERNAME;$script:savedSshClient=$env:SSH_CLIENT
            $env:COMPUTERNAME='fixture';$env:SSH_CLIENT='8.8.8.8 12345 22'
            $script:installerInProgress=$false;$script:mediaExists=$false;$script:diskAttached=$false
            $script:diskPaths=[collections.generic.List[string]]::new()
            $script:processes=@();$script:folders=@([pscustomobject]@{Name='api-baseline-'+$script:taskId
                FullName=$script:taskFolder;Attributes=[IO.FileAttributes]::Directory})
        }
        AfterEach {
            if($null -eq $script:savedComputerName){Remove-Item Env:COMPUTERNAME -ErrorAction SilentlyContinue}
            else{$env:COMPUTERNAME=$script:savedComputerName}
            if($null -eq $script:savedSshClient){Remove-Item Env:SSH_CLIENT -ErrorAction SilentlyContinue}
            else{$env:SSH_CLIENT=$script:savedSshClient}
        }
        AfterAll {
            if($script:fixtureDriveCreated){Remove-PSDrive -Name C -ErrorAction Stop}
        }
        It 'reports an idle service and bare msiexec as clean without probing disks' {
            $script:processes=@([pscustomobject]@{Name='msiexec.exe';CommandLine=$null})
            $result=(& $installerGuardBody|ConvertFrom-Json)
            $result.taskId|Should -BeExactly $taskId
            $result.msiserverState|Should -BeExactly 'Running'
            $result.windowsInstallerInProgress|Should -BeFalse
            $result.veeamSetupPresent|Should -BeFalse
            $result.taskWorkerPresent|Should -BeFalse
            $result.taskMediaAttached|Should -BeFalse
            ($result.PSObject.Properties.Name|Sort-Object) -join ','|Should -BeExactly 'hostName,msiserverState,nonce,runId,taskId,taskMediaAttached,taskWorkerPresent,veeamSetupPresent,windowsInstallerInProgress'
            $diskPaths.Count|Should -Be 0
        }
        It 'flags a quoted worker path belonging to the verified task' {
            $script:processes=@([pscustomobject]@{Name='pwsh.exe';CommandLine=('pwsh.exe -File "'+$taskFolder+'/worker.ps1" -NonInteractive')})
            $result=(& $installerGuardBody|ConvertFrom-Json)
            $result.taskWorkerPresent|Should -BeTrue
            $result.taskMediaAttached|Should -BeFalse
        }
        It 'queries only an existing owned upgrade ISO by ImagePath and flags its attachment' {
            $script:mediaExists=$true;$script:diskAttached=$true
            $result=(& $installerGuardBody|ConvertFrom-Json)
            $result.taskMediaAttached|Should -BeTrue
            @($diskPaths).Count|Should -Be 1
            $diskPaths[0]|Should -BeExactly (Join-Path $taskFolder 'upgrade.iso')
        }
        It 'treats a missing or blank pwsh command line as unknown, not safe' {
            foreach($commandLine in @($null,'','  ')){
                $script:processes=@([pscustomobject]@{Name='pwsh.exe';CommandLine=$commandLine})
                {& $installerGuardBody}|Should -Throw '*WorkerInspection*'
            }
            $diskPaths.Count|Should -Be 0
        }
    }
    Describe 'Assessment connection and installer safety proofs' {
        BeforeAll {
            $assessment=Join-Path $PSScriptRoot '../../lab/guest/Invoke-ApiBaselineAssessment.ps1'
            $tokens=$null;$parseErrors=$null
            $ast=[Management.Automation.Language.Parser]::ParseFile($assessment,[ref]$tokens,[ref]$parseErrors)
            if($parseErrors.Count){throw 'Assessment script does not parse'}
            foreach($name in @('Get-ApiBaselineConnectionProof','Test-ApiBaselineTlsLeaf')){
                $definition=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -EQ $name)[0]
                . ([scriptblock]::Create($definition.Extent.Text))
            }
            $script:expectedId='12345678-1234-1234-1234-123456789abc'
            $script:origin=[uri]'https://fixture:9419/'
            $script:state=@{AutomaticAccessDiscovery=$true;AdministratorReadsRestricted=$false;AuthenticationMethod='Password';ApiRevision='1.3-rev3';TransportSecurity='Verified'
                AccessValidation='IdentityInventoryReadValidated';RoleSource='ViewAllUsers'
                AdminOperationAccess=@{ViewAllUsers='ReadValidated'};VbrId=$script:expectedId;Origin=$script:origin.AbsoluteUri
                RoleValidation='Unavailable';AssignedRoles=@();ConnectedAt=[datetime]::UtcNow
                AccessValidatedAt=[datetime]::UtcNow;AdminOperationValidatedAt=@{ViewAllUsers=[datetime]::UtcNow}}
            function Get-MtConnectionState {param($Service) return $script:state}
        }
        BeforeEach {
            $script:state.AutomaticAccessDiscovery=$true; $script:state.AdministratorReadsRestricted=$false; $script:state.VbrId=$script:expectedId
            $script:state.RoleValidation='Unavailable'; $script:state.AssignedRoles=@()
            $script:state.AdminOperationAccess.ViewAllUsers='ReadValidated'
        }
        It 'requires Auto administrator inventory access and exact identity before and after an assessment' {
            $proof=Get-ApiBaselineConnectionProof $expectedId $origin
            $proof.automaticAccessDiscovery|Should -BeTrue
            $proof.administratorReadsRestricted|Should -BeFalse
            @($proof.Keys)|Should -Not -Contain 'profile'
            @($proof.Keys)|Should -Not -Contain 'accessMode'
            $state.AutomaticAccessDiscovery=1
            {Get-ApiBaselineConnectionProof $expectedId $origin}|Should -Throw '*Lab.ApiBaselineConnectionProof*'
            $state.AutomaticAccessDiscovery=$true;$state.AdministratorReadsRestricted=0
            {Get-ApiBaselineConnectionProof $expectedId $origin}|Should -Throw '*Lab.ApiBaselineConnectionProof*'
            $state.AdministratorReadsRestricted=$false;$state.VbrId='ffffffff-ffff-ffff-ffff-ffffffffffff'
            {Get-ApiBaselineConnectionProof $expectedId $origin}|Should -Throw '*Lab.ApiBaselineConnectionProof*'
        }
        It 'does not require a direct role match but rejects unsafe roles and unvalidated inventory' {
            $state.RoleValidation='InventoryIncomplete'
            (Get-ApiBaselineConnectionProof $expectedId $origin).roleValidation|Should -BeExactly 'InventoryIncomplete'
            $state.RoleValidation='DirectAssignmentMatched'
            $state.AssignedRoles=@([pscustomobject]@{Name='Backup Administrator';Id=$expectedId})
            @( (Get-ApiBaselineConnectionProof $expectedId $origin).assignedRoles ).Count|Should -Be 1
            $state.AdminOperationAccess.ViewAllUsers='ReadDenied'
            {Get-ApiBaselineConnectionProof $expectedId $origin}|Should -Throw '*Lab.ApiBaselineConnectionProof*'
        }
        It 'uses platform TLS authentication without a certificate-bypass callback and bounds socket operations' {
            $text=[IO.File]::ReadAllText($assessment)
            $text|Should -Match 'AuthenticateAsClientAsync\(\$options,\$deadline.Token\)'
            $text|Should -Match '\$options.TargetHost=\$Origin.Host'
            $text|Should -Match 'GetRawCertData\(\)'
            $text|Should -Not -Match 'RemoteCertificateValidationCallback|ServerCertificateValidationCallback'
            {Test-ApiBaselineTlsLeaf ([uri]'https://127.0.0.1:1/') ('0'*64)}|Should -Throw
        }
        It 'suppresses async completion values so the TLS helper returns only its certificate hash' {
            $text=[IO.File]::ReadAllText($assessment)
            $awaits=[regex]::Matches($text,'(?m)^\s*\$null=\$(?:connect|authentication)\.GetAwaiter\(\)\.GetResult\(\)\s*$')
            $awaits.Count|Should -Be 2
            $body="param(`$connect,`$authentication)`n"+(@($awaits|ForEach-Object Value)-join "`n")
            $completion=[Threading.Tasks.Task]::Delay(1)
            @(& ([scriptblock]::Create($body)) $completion $completion).Count|Should -Be 0
        }
        It 'parses the read-only installer guard without leaking process command lines in its output' {
            $guard=Join-Path $PSScriptRoot '../../lab/guest/Test-ApiBaselineInstallerActivity.ps1'
            $tokens=$null;$errors=$null
            $null=[Management.Automation.Language.Parser]::ParseFile($guard,[ref]$tokens,[ref]$errors)
            $errors.Count|Should -Be 0
            $source=[IO.File]::ReadAllText($guard)
            $source|Should -Match 'Get-DiskImage'
            $source|Should -Match 'Get-DiskImage -ImagePath \$image'
            $source|Should -Match 'Installer/InProgress'
            $source|Should -Not -Match 'Stop-Process|Dismount-DiskImage|Stop-Service'
        }
    }
    Describe 'SSH bootstrap journal and cleanup round trip' {
        BeforeAll {
            $file=Join-Path $PSScriptRoot '../../lab/guest/Initialize-ApiBaselineSsh.ps1'
            $tokens=$null;$errors=$null
            $ast=[Management.Automation.Language.Parser]::ParseFile($file,[ref]$tokens,[ref]$errors)
            foreach($name in @('StopLab','Journal','Clean','PrivateAddress','RuleIdentity')){
                $definition=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst]},$true)|Where-Object Name -EQ $name)[0]
                . ([scriptblock]::Create($definition.Extent.Text))
            }
            function Get-NetFirewallRule {param($Name,$ErrorAction) return $null}
            function Get-CimInstance {param($ClassName,$Filter,$ErrorAction) return $null}
            function AssertAcl {param($Path)}
            function Get-NetFirewallPortFilter {process{[pscustomobject]@{Protocol='TCP';LocalPort='22'}}}
            function Get-NetFirewallAddressFilter {process{[pscustomobject]@{RemoteAddress='8.8.8.8';LocalAddress='10.1.2.3'}}}
        }
        BeforeEach {
            $script:folder=Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
            $null=New-Item -ItemType Directory -Path $script:folder
            $script:keys=Join-Path $script:folder 'authorized_keys'
            $script:ruleName='fixture-rule'
            $script:c=[pscustomobject]@{taskId='a'*16;nonce='b'*32;runId='c'*32;hostName='fixture';publicKey='ssh-ed25519 AAAATEST fixture-task'}
        }
        It 'executes bootstrap journal creation, bridge property updates and cleanup read without Windows calls' {
            $j=@{taskId=$c.taskId;nonce=$c.nonce;runId=$c.runId;hostName=$c.hostName;state='OPEN';keysFileExisted=$true;startedSshd=$false;bridgePid=$null;bridgeStartedUtc=$null;bridgePath=$null}
            Journal $j
            $bridge=Get-Content (Join-Path $folder 'journal.json') -Raw|ConvertFrom-Json
            $bridge.bridgePid=999999;$bridge.bridgeStartedUtc='2026-01-01T00:00:00Z';$bridge.bridgePath='fixture'
            Journal $bridge
            [IO.File]::WriteAllText($keys,"ssh-ed25519 FOREIGN foreign-é`n"+$c.publicKey+"`r`n",[Text.UTF8Encoding]::new($false))
            & 'Clean'
            (Get-Content (Join-Path $folder 'journal.json') -Raw|ConvertFrom-Json).state|Should -Be 'CLEAN'
            [IO.File]::ReadAllText($keys)|Should -Be "ssh-ed25519 FOREIGN foreign-é`n"
        }
        It 'confirms no-change cleanup when the task folder was never created' {
            Remove-Item -LiteralPath $folder
            {& 'Clean'}|Should -Not -Throw
        }
        It 'cleans task access without stopping a foreign process when Windows reuses the bridge PID' {
            $j=@{taskId=$c.taskId;nonce=$c.nonce;runId=$c.runId;hostName=$c.hostName;state='RUNNING';keysFileExisted=$true;startedSshd=$false;bridgePid=777123;bridgeStartedUtc=[DateTime]::UtcNow.AddHours(-1).ToString('o')}
            Journal $j
            [IO.File]::WriteAllText($keys,"ssh-ed25519 FOREIGN keep`n"+$c.publicKey+"`n")
            Mock Get-CimInstance {[pscustomobject]@{ProcessId=777123;CreationDate=[DateTime]::UtcNow;ExecutablePath='C:\Windows\System32\notepad.exe';CommandLine='foreign process'}}
            Mock Stop-Process {}
            & 'Clean'
            Should -Invoke Stop-Process -Exactly -Times 0
            [IO.File]::ReadAllText($keys)|Should -Be "ssh-ed25519 FOREIGN keep`n"
            (Get-Content (Join-Path $folder 'journal.json') -Raw|ConvertFrom-Json).state|Should -Be 'CLEAN'
        }
        It 'distinguishes existing private peer SSH rules from public exposure' {
            foreach($address in @('10.64.30.5/32','10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')){PrivateAddress $address|Should -BeTrue}
            foreach($address in @('0.0.0.0/0','10.0.0.0/0','8.8.8.8/32','Internet','Any')){PrivateAddress $address|Should -BeFalse}
        }
        It 'verifies a singleton CIM rule without relying on its missing Count property' {
            $c|Add-Member controllerIp '8.8.8.8';$c|Add-Member privateIp '10.1.2.3'
            $rule=[pscustomobject]@{Count=$null;Direction='Inbound';Action='Allow';Enabled='True';Profile='Any';Description=('api-baseline-'+$c.taskId+'-'+$c.nonce)}
            RuleIdentity $rule|Should -BeTrue
            RuleIdentity @($rule,$rule)|Should -BeFalse
        }
    }
}
