function InvokeVbrSchedulePolicyTests {
    Describe 'Configurable weekday schedule coverage' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            . "$PSScriptRoot/../../../pack/helpers/35.Reporting.ps1"
            $script:jobId = '11111111-1111-1111-1111-111111111111'
            $script:weekdays = @('Monday','Tuesday','Wednesday','Thursday','Friday')
            $script:job = Get-Content "$PSScriptRoot/../fixtures/agent-windows.json" -Raw | ConvertFrom-Json
            $script:config = @{ schedule = @{ isEnabled = $true; daily = @{ isEnabled = $true; dailyKind = 'Everyday' } } }
        }
        BeforeEach {
            $script:job = Get-Content "$PSScriptRoot/../fixtures/agent-windows.json" -Raw | ConvertFrom-Json
            $script:config = @{ schedule = @{ isEnabled = $true; daily = @{ isEnabled = $true; dailyKind = 'Everyday' } } }
        }

        It 'retains the seven-day configuration default and supports a weekday override' {
            (Test-VbrConfigurationBackup $config Schedule).Status | Should -Be 'Pass'
            $config.schedule.daily.dailyKind = 'WeekDays'
            (Test-VbrConfigurationBackup $config Schedule).Status | Should -Be 'Fail'
            $verdict = Test-VbrConfigurationBackup $config Schedule -RequiredDays $weekdays
            $verdict.Status | Should -Be 'Pass'
            $verdict.Measured.ScheduledDays | Should -HaveCount 5
        }
        It 'checks selected configuration days as a subset, and fails if a required day is missing' {
            $config.schedule.daily.dailyKind = 'SelectedDays'
            $config.schedule.daily.days = @('Monday','Wednesday','Friday')
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @('Monday','Wednesday')).Status | Should -Be 'Pass'
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @('Monday','Tuesday')).Status | Should -Be 'Fail'
            $config.schedule.daily.days = @('Monday')
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @('Monday')).Status | Should -Be 'Pass'
            $config.schedule.isEnabled = $false
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @('Monday')).Status | Should -Be 'Fail'
        }
        It 'never passes missing, unknown, malformed or case-inconsistent configuration schedule evidence' {
            $config.schedule.daily.dailyKind = $null
            (Test-VbrConfigurationBackup $config Schedule).Status | Should -Be 'Investigate'
            $config.schedule.daily.dailyKind = 'Hourly'
            (Test-VbrConfigurationBackup $config Schedule).Status | Should -Be 'Investigate'
            $config.schedule.daily.dailyKind = 'SelectedDays'
            foreach ($invalidDays in @($null, @(), 'Monday', @('Monday','Monday'), @('monday'), @('Funday'), @('Monday',$null))) {
                $config.schedule.daily.days = $invalidDays
                (Test-VbrConfigurationBackup $config Schedule).Status | Should -Be 'Investigate'
            }
            $config.schedule.daily.isEnabled = $null
            (Test-VbrConfigurationBackup $config Schedule).Status | Should -Be 'Investigate'
        }
        It 'retains the seven-day job default while allowing weekdays and selected subsets' {
            $job.schedule.daily.dailyKind = 'Everyday'
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily).Status | Should -Be 'Pass'
            $job.schedule.daily.dailyKind = 'WeekDays'
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily).Status | Should -Be 'Fail'
            $verdict = Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily -RequiredDays $weekdays
            $verdict.Status | Should -Be 'Pass'
            $verdict.Measured[0].ScheduledDays | Should -HaveCount 5
            $job.schedule.daily.dailyKind = 'SelectedDays'
            $job.schedule.daily | Add-Member -NotePropertyName days -NotePropertyValue @('Monday','Wednesday','Friday') -Force
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily -RequiredDays @('Monday','Wednesday')).Status | Should -Be 'Pass'
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily -RequiredDays @('Monday','Tuesday')).Status | Should -Be 'Fail'
            $job.schedule.daily.days = @('Monday')
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily -RequiredDays @('Monday')).Status | Should -Be 'Pass'
        }
        It 'fails disabled jobs, off automatic execution or off schedule regardless of weekday coverage' {
            foreach ($property in @('isDisabled','runAutomatically','isEnabled')) {
                $source = Get-Content "$PSScriptRoot/../fixtures/agent-windows.json" -Raw | ConvertFrom-Json
                switch ($property) {
                    'isDisabled' { $source.isDisabled = $true }
                    'runAutomatically' { $source.schedule.runAutomatically = $false }
                    'isEnabled' { $source.schedule.daily.isEnabled = $false }
                }
                (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $source (Get-Date))) @($jobId) Daily).Status | Should -Be 'Fail'
            }
        }
        It 'investigates unknown and malformed job day evidence rather than inferring coverage' {
            $job.schedule.daily.dailyKind = 'SelectedDays'
            foreach ($invalidDays in @($null, @(), 'Monday', @('Monday','Monday'), @('monday'), @('Funday'), @('Monday',$null))) {
                $job.schedule.daily | Add-Member -NotePropertyName days -NotePropertyValue $invalidDays -Force
                (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily).Status | Should -Be 'Investigate'
            }
            $job.schedule.daily.dailyKind = 'Monthly'
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily).Status | Should -Be 'Investigate'
            $job.schedule.daily.dailyKind = 'Everyday'
            $job.schedule.daily.isEnabled = $null
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily).Status | Should -Be 'Investigate'
        }
        It 'rejects duplicate or invalid required days without a clean verdict' {
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @('Monday','Monday')).Status | Should -Be 'Investigate'
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @('monday')).Status | Should -Be 'Investigate'
            (Test-VbrConfigurationBackup $config Schedule -RequiredDays @()).Status | Should -Be 'Investigate'
            (Test-VbrJobPolicy @((ConvertTo-VbrJobCapability $job (Get-Date))) @($jobId) Daily -RequiredDays @('Monday','Monday')).Status | Should -Be 'Investigate'
            $text = Get-VbrControlPolicyText 2003 @{ RequiredConfigurationBackupDays = @('SENTINEL_PRIVATE_[link](https://example.invalid)') }
            $text | Should -Not -Match 'SENTINEL_PRIVATE|https://'
            $text | Should -Match 'invalid weekday policy'
            (Get-VbrControlPolicyText 2012 @{ RequiredJobBackupDays = @('Monday','Wednesday') }) | Should -Match 'Monday, Wednesday'
        }
        It 'defines native setting bindings and pack defaults independently for both controls' {
            $pack = Get-Content "$PSScriptRoot/../../../pack/maester-pack.json" -Raw | ConvertFrom-Json
            foreach ($item in @(@('2003','RequiredConfigurationBackupDays'), @('2012','RequiredJobBackupDays'))) {
                $key = "VBR.$($item[1])"
                $pack.Settings.PSObject.Properties[$key].Value.Type | Should -Be 'string[]'
                $pack.Settings.PSObject.Properties[$key].Value.Default | Should -HaveCount 7
                $testSource = Get-Content "$PSScriptRoot/../../../pack/tests/Test.MP.VBR.$($item[0]).ps1" -Raw
                $testSource | Should -Match ([regex]::Escape("MaesterParameter(Setting = '$key')"))
                $testSource | Should -Match 'ValidateCount\(1,7\)'
                $testSource | Should -Match ([regex]::Escape("$($item[1]) = `$$($item[1])"))
            }
        }
    }
}
