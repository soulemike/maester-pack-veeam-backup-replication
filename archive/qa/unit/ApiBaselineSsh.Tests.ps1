function InvokeVbrApiBaselineSshTests {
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
