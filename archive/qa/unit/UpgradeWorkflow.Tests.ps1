function Invoke-VbrUpgradeWorkflowTests {
    Describe 'Bounded upgrade workflow contracts (offline)' {
        BeforeAll {
            $script:mainPath=[IO.Path]::GetFullPath("$PSScriptRoot/../../lab/guest/Invoke-VbrUpgrade.ps1")
            $script:workerPath=[IO.Path]::GetFullPath("$PSScriptRoot/../../lab/guest/Invoke-VbrUpgradeWorker.ps1")
            $script:mainSource=[IO.File]::ReadAllText($mainPath);$script:workerSource=[IO.File]::ReadAllText($workerPath)
            $tokens=$null;$errors=$null
            $script:mainAst=[Management.Automation.Language.Parser]::ParseFile($mainPath,[ref]$tokens,[ref]$errors)
            $script:mainErrors=@($errors)
            $null=[Management.Automation.Language.Parser]::ParseFile($workerPath,[ref]$tokens,[ref]$errors)
            $script:workerErrors=@($errors)
            foreach($name in @('Fail','Small','Check-Template','Test-UpgradeActivity')){
                $node=$mainAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
                . ([scriptblock]::Create($node.Extent.Text))
            }
        }
        It 'parses both scripts and contains no automatic rollback, restoration or VM power operation' {
            $mainErrors.Count|Should -Be 0;$workerErrors.Count|Should -Be 0
            ($mainSource+$workerSource)|Should -Not -Match 'Start-VBRRestore|Restore-VBR|New-AzVM|Stop-AzVM|Restart-Computer|New-ScheduledTask'
        }
        It 'builds the minimal answer file while preserving explicit license and diagnostic settings' {
            $script:TaskFolder=$TestDrive;$script:options=[pscustomobject]@{autoUpdateEnabled=$true;proactiveSupportEnabled=$false}
            $names=@('ACCEPT_EULA','ACCEPT_LICENSING_POLICY','ACCEPT_THIRDPARTY_LICENSES','ACCEPT_REQUIRED_SOFTWARE','VBR_LICENSE_FILE','VBR_LICENSE_AUTOUPDATE','VBR_PROACTIVE_SUPPORT','VBR_SERVICE_PASSWORD','VBR_PRESERVE_SERVICE_ACCOUNT','VBR_ENTRAID_DATABASE_INSTALL','VBR_AUTO_UPGRADE','REBOOT_IF_REQUIRED')
            $template='<unattendedInstallationConfiguration bundle="Vbr" mode="upgrade" version="1.1"><properties>'+(($names|ForEach-Object{'<property name="'+$_+'" value="" />'}) -join '')+'</properties></unattendedInstallationConfiguration>'
            $path=Join-Path $TestDrive 'template.xml';[IO.File]::WriteAllText($path,$template)
            Check-Template $path
            $xml=[xml][IO.File]::ReadAllText((Join-Path $TestDrive 'upgrade-answer.xml'))
            $values=@{};foreach($p in $xml.DocumentElement.properties.property){$values[$p.name]=$p.value}
            $values['VBR_LICENSE_AUTOUPDATE']|Should -Be '1';$values['VBR_PROACTIVE_SUPPORT']|Should -Be '0'
            $values['VBR_PRESERVE_SERVICE_ACCOUNT']|Should -Be '1'
            foreach($key in @('VBR_ENTRAID_DATABASE_INSTALL','VBR_AUTO_UPGRADE','REBOOT_IF_REQUIRED')){$values[$key]|Should -Be '0'}
            $values.ContainsKey('VBR_SERVICE_PASSWORD')|Should -BeFalse
            $values.ContainsKey('VBR_LICENSE_FILE')|Should -BeFalse
        }
        It 'has a single-use launch marker and leaves a timed-out installer running rather than killing it' {
            $workerSource|Should -Match '\[IO\.FileMode\]::CreateNew'
            $workerSource|Should -Match "WaitForExit\(3600000\).*state='PENDING'"
            $workerSource|Should -Not -Match 'Stop-Process|\.Kill\('
            $mainSource|Should -Match "state='POINT_OF_NO_RETURN'"
            $mainSource|Should -Match 'if\(\$point\).*state=''PENDING'''
        }
        It 'uses documented nested backup result and repository settings before any installer launch' {
            $mainSource|Should -Match 'Need \$session\.RootElement ''result'''
            $mainSource|Should -Match 'Need \$repo\.RootElement ''repository'''
            $mainSource|Should -Match 'Setup\\Silent\\AnswerFiles\\VBR\\VbrAnswerFile_upgrade\.xml'
            $mainSource|Should -Not -Match 'Str \$doc\.RootElement ''access_token'''
        }
        It 'keeps a leftover unknown installer child pending and requires sixty seconds of clean observations' {
            $started=[DateTime]::UtcNow.AddMinutes(-1)
            $child=[pscustomobject]@{ProcessId=101;ParentProcessId=100;CreationDate=[DateTime]::UtcNow;Name='unknown-helper.exe';ExecutablePath='C:\Windows\Temp\unknown-helper.exe';CommandLine='background migration'}
            $activity=Test-UpgradeActivity -Processes @($child) -InstallerPid 100 -Started $started -IsoRoot 'Z:\' -OwnedFolder 'C:\task' -ObserverPid 999
            $activity|Should -BeTrue
            $(if($activity){'PENDING'}else{'TERMINAL'})|Should -Be 'PENDING'
            $mainSource|Should -Match 'TotalSeconds -ge 60'
            $child.ParentProcessId=1;$child.ExecutablePath='Z:\another-helper.exe'
            (Test-UpgradeActivity -Processes @($child) -InstallerPid 100 -Started $started -IsoRoot 'Z:\' -OwnedFolder 'C:\task' -ObserverPid 999)|Should -BeTrue
        }
        It 'does not mistake the verified SSH shell ancestry for installer activity but still detects an installer child' {
            $now=[DateTime]::UtcNow
            $ssh=[pscustomobject]@{ProcessId=10;ParentProcessId=1;CreationDate=$now.AddMinutes(-3);Name='sshd-session.exe';ExecutablePath='C:\Windows\sshd-session.exe';CommandLine='sshd-session'}
            $shell=[pscustomobject]@{ProcessId=11;ParentProcessId=10;CreationDate=$now.AddMinutes(-2);Name='cmd.exe';ExecutablePath='C:\Windows\System32\cmd.exe';CommandLine='cmd.exe /c pwsh.exe -File C:/task/bridge.ps1 -TaskFolder C:/task'}
            $observer=[pscustomobject]@{ProcessId=12;ParentProcessId=11;CreationDate=$now.AddMinutes(-1);Name='pwsh.exe';ExecutablePath='C:\tools\pwsh.exe';CommandLine='pwsh.exe -File C:/task/bridge.ps1 -TaskFolder C:/task'}
            (Test-UpgradeActivity -Processes @($ssh,$shell,$observer) -InstallerPid 0 -IsoRoot 'Z:\' -OwnedFolder 'C:\task' -ObserverPid 12)|Should -BeFalse
            $helper=[pscustomobject]@{ProcessId=101;ParentProcessId=100;CreationDate=$now;Name='unknown-helper.exe';ExecutablePath='C:\temp\helper.exe';CommandLine='migration'}
            (Test-UpgradeActivity -Processes @($ssh,$shell,$observer,$helper) -InstallerPid 100 -Started $now.AddSeconds(-1) -IsoRoot 'Z:\' -OwnedFolder 'C:\task' -ObserverPid 12)|Should -BeTrue
        }
    }
}
