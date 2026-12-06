function Invoke-VbrUpgradePrecheckTests {
    Describe 'Read-only upgrade precheck gates (offline)' {
        BeforeAll {
            $script:precheckSource=[IO.File]::ReadAllText([IO.Path]::GetFullPath("$PSScriptRoot/../../lab/guest/Invoke-VbrUpgradePrecheck.ps1"))
            $tokens=$null;$parseErrors=$null
            $script:precheckAst=[Management.Automation.Language.Parser]::ParseInput($precheckSource,[ref]$tokens,[ref]$parseErrors)
            $script:parseErrors=@($parseErrors)
            foreach($name in @('Stop-Precheck','Read-SmallFile','Check-StagedPolicy','Mark')) {
                $node=$precheckAst.Find({param($n)$n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true)
                . ([scriptblock]::Create($node.Extent.Text))
            }
            $script:precheckDirectory=Join-Path ([IO.Path]::GetFullPath("$PSScriptRoot/../../../.tools")) ('precheck-unit-'+[guid]::NewGuid().ToString('N'))
            $null=[IO.Directory]::CreateDirectory($precheckDirectory)
        }
        AfterAll {
            foreach($file in @('empty.json','on.json','unknown.json')){[IO.File]::Delete((Join-Path $precheckDirectory $file))}
            [IO.Directory]::Delete($precheckDirectory)
        }
        It 'parses without executing Windows APIs or a finally exit' {
            $parseErrors.Count|Should -Be 0
            $precheckSource|Should -Not -Match 'Start-VBRConfigurationBackupJob|Start-VBRJob|Start-VBRRestore|Mount-DiskImage|Start-Service|Set-ItemProperty|Set-VBR'
            $precheckSource|Should -Match 'if\(\$checks\.trustAndTls -and \$checks\.loggingSafe\)'
        }
        It 'compiles the pinned TLS callback and never accepts certificate errors' {
            $command=$precheckAst.Find({param($n)$n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Add-Type'},$true)
            $source=$command.CommandElements[-1].Value
            if(-not ('VbrUpgradePinnedTlsHandler' -as [type])){Add-Type -TypeDefinition $source}
            $handler=[VbrUpgradePinnedTlsHandler]::new(('0'*64))
            try{
                $handler.UseProxy|Should -BeFalse
                $handler.AllowAutoRedirect|Should -BeFalse
                $handler.ServerCertificateCustomValidationCallback.Invoke($null,$null,$null,[Net.Security.SslPolicyErrors]::None)|Should -BeFalse
            }finally{$handler.Dispose()}
        }
        It 'treats enabled and malformed staged policy as blockers without changing policy' {
            $empty=Join-Path $precheckDirectory 'empty.json';[IO.File]::WriteAllText($empty,'{}')
            Check-StagedPolicy $empty|Should -BeFalse
            $on=Join-Path $precheckDirectory 'on.json';[IO.File]::WriteAllText($on,'{"PowerShellPolicies":{"ModuleLogging":{"EnableModuleLogging":true}}}')
            {Check-StagedPolicy $on}|Should -Throw 'Lab.UpgradePrecheck.LoggingEnabled'
            $unknown=Join-Path $precheckDirectory 'unknown.json';[IO.File]::WriteAllText($unknown,'{"PowerShellPolicies":{"ModuleLogging":{"EnableModuleLogging":"true"}}}')
            {Check-StagedPolicy $unknown}|Should -Throw 'Lab.UpgradePrecheck.StagedPolicyUnknown'
        }
        It 'records logging failure as false and never enters login after a failed gate' {
            $script:checks=[ordered]@{trustAndTls=$true};$script:reasons=[collections.generic.List[string]]::new();$called=$false
            Mark 'loggingSafe' {Stop-Precheck 'LoggingEnabled'}
            if($checks.trustAndTls -and $checks.loggingSafe){$called=$true}
            $checks.loggingSafe|Should -BeFalse
            $called|Should -BeFalse
            $reasons|Should -Contain 'Lab.UpgradePrecheck.LoggingEnabled'
        }
    }
}
