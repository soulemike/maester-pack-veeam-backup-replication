function InvokeVbrVerdictConsistencyTests {
    Describe 'Known failures and unresolved evidence remain consistent' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            $script:repoId = '44444444-4444-4444-4444-444444444444'
            $script:jobId = '11111111-1111-1111-1111-111111111111'
            $script:sessionId = '66666666-6666-6666-6666-666666666666'
        }

        It 'fails known offline or stale repository state despite unknown companion state' {
            foreach ($check in @('Online','Capacity')) {
                foreach ($repo in @(
                    @{id=$repoId;isOnline=$false;isOutOfDate=$null;capacityGB=$null;freeGB=$null},
                    @{id=$repoId;isOnline=$null;isOutOfDate=$true;capacityGB=$null;freeGB=$null}
                )) {
                    $verdict = Test-VbrRepositoryPolicy @($repo) @($repoId) $check
                    $verdict.Status | Should -Be 'Fail'
                    $verdict.ObjectIds | Should -Contain $repoId
                    $verdict.Reason | Should -Match 'unresolved objects=1'
                    $verdict.Measured | Should -HaveCount 1
                    $verdict.Measured[0].Online | Should -Be $repo.isOnline
                    $verdict.Measured[0].OutOfDate | Should -Be $repo.isOutOfDate
                    if ($check -eq 'Capacity') {
                        $verdict.Measured[0].FreeGB | Should -BeNullOrEmpty
                        $verdict.Measured[0].FreePercent | Should -BeNullOrEmpty
                    }
                }
            }
        }

        It 'fails offline state even when capacity is invalid, without claiming a usable free-space measurement' {
            $verdict = Test-VbrRepositoryPolicy @(@{id=$repoId;isOnline=$false;isOutOfDate=$false;capacityGB=0;freeGB=20}) @($repoId) Capacity
            $verdict.Status | Should -Be 'Fail'
            $verdict.Reason | Should -Match 'unresolved objects=1'
            $verdict.Measured[0].FreeGB | Should -BeNullOrEmpty
            $verdict.Measured[0].FreePercent | Should -BeNullOrEmpty
        }

        It 'investigates otherwise healthy repositories with invalid capacity and retains every expected measured row' {
            $otherId = '88888888-8888-8888-8888-888888888888'
            $states = @(
                @{id=$repoId;isOnline=$true;isOutOfDate=$false;capacityGB=100;freeGB=40},
                @{id=$otherId;isOnline=$true;isOutOfDate=$false;capacityGB=5;freeGB=6}
            )
            $verdict = Test-VbrRepositoryPolicy $states @($repoId,$otherId) Capacity
            $verdict.Status | Should -Be 'Investigate'
            $verdict.ObjectIds | Should -Contain $otherId
            $verdict.Measured | Should -HaveCount 2
            $verdict.Measured[0].FreePercent | Should -Be 40
            $verdict.Measured[1].FreeGB | Should -BeNullOrEmpty
        }

        It 'fails either known-disabled configuration schedule boolean before unknown companion evidence' {
            foreach ($pair in @(@($false,$null),@($null,$false))) {
                $options = @{schedule=@{isEnabled=$pair[0];daily=@{isEnabled=$pair[1];dailyKind=$null}}}
                $verdict = Test-VbrConfigurationBackup $options Schedule
                $verdict.Status | Should -Be 'Fail'
                $verdict.Measured.Enabled | Should -Be $pair[0]
                $verdict.Measured.DailyEnabled | Should -Be $pair[1]
                $verdict.Measured.ScheduledDays | Should -HaveCount 0
            }
            $options = @{schedule=@{isEnabled=$null;daily=@{isEnabled=$null;dailyKind='Everyday'}}}
            $verdict = Test-VbrConfigurationBackup $options Schedule
            $verdict.Status | Should -Be 'Investigate'
            $verdict.Measured.ScheduledDays | Should -HaveCount 7
        }

        It 'keeps malformed configuration days unresolved without a known disabled flag' {
            $options = @{schedule=@{isEnabled=$true;daily=@{isEnabled=$true;dailyKind='SelectedDays';days=@('Funday')}}}
            (Test-VbrConfigurationBackup $options Schedule).Status | Should -Be 'Investigate'
            (Test-VbrConfigurationBackup @{restorePointsToKeep=14.5} Retention).Status | Should -Be 'Investigate'
        }

        It 'keeps application-aware review informational regardless of setting or classification' {
            foreach ($classified in @($false,$true)) {
                foreach ($setting in @($false,$true,$null)) {
                    $state = if ($null -eq $setting) { 'Unknown' } else { 'Supported' }
                    $job = [pscustomobject]@{Id=$jobId;Family='VMware';ApplicationAware=[pscustomobject]@{State=$state;Value=$setting}}
                    $ids = if ($classified) { @($jobId) } else { @() }
                    $verdict = Test-VbrJobPolicy @($job) @($jobId) ApplicationAware -ClassifiedJobIds $ids
                    $verdict.Status | Should -Be 'Investigate'
                    $verdict.Measured[0].ItemStatus | Should -Be 'Investigate'
                    $verdict.Measured[0].Value | Should -Be $setting
                    $verdict.Measured[0].Classified | Should -Be $classified
                    $verdict.Reason | Should -Match 'SQL Server or Active Directory'
                }
            }
            $job.Family = 'Unknown'; $job.ApplicationAware = [pscustomobject]@{State='Supported';Value=$false}
            (Test-VbrJobPolicy @($job) @($jobId) ApplicationAware -ClassifiedJobIds @($jobId)).Status | Should -Be 'Investigate'
        }

        It 'identifies a retention-unit mismatch without converting days to restore points' {
            $job = [pscustomobject]@{Id=$jobId;Family='VMware';Retention=[pscustomobject]@{State='Supported';Value=14;Unit='Days'}}
            $verdict = Test-VbrJobPolicy @($job) @($jobId) RestorePoints
            $verdict.Status | Should -Be 'Investigate'
            $verdict.Reason | Should -Match 'different unit'
            $verdict.Measured[0].Unit | Should -Be 'Days'
            $verdict.Measured[0].Value | Should -Be 14
        }

        It 'fails a canceled terminal Success and exposes observed cancellation' {
            $now = [DateTimeOffset]::Parse('2026-11-30T12:00:00Z')
            $session = @{id=$sessionId;jobId=$jobId;creationTime=$now.AddHours(-2).ToString('o');endTime=$now.AddHours(-1).ToString('o');state='Stopped';sessionType='BackupJob';result=@{isCanceled=$true;result='Success'}}
            $verdict = Test-VbrSessionPolicy @($session) @($jobId) Outcome -Now $now
            $verdict.Status | Should -Be 'Fail'
            $verdict.Measured[0].Canceled | Should -BeTrue
            $verdict.Measured[0].Result | Should -Be 'Success'
            $verdict.Reason | Should -Match 'canceled'
            $verdict = Test-VbrSessionPolicy @($session) @($jobId) Running -Now $now
            $verdict.Status | Should -Be 'Pass'
        }

        It 'distinguishes overlong active sessions and missing history from terminal failures' {
            $now = [DateTimeOffset]::Parse('2026-11-30T12:00:00Z')
            $session = @{id=$sessionId;jobId=$jobId;creationTime=$now.AddHours(-13).ToString('o');state='Working';sessionType='BackupJob'}
            $verdict = Test-VbrSessionPolicy @($session) @($jobId) Running -Now $now
            $verdict.Status | Should -Be 'Fail'
            $verdict.Reason | Should -Match 'running threshold'
            $verdict.Reason | Should -Not -Match 'terminal outcome|terminal session'
            $verdict = Test-VbrSessionPolicy @() @($jobId) Outcome -Now $now
            $verdict.Status | Should -Be 'Investigate'
            $verdict.Reason | Should -Match 'no visible backup result'
        }
        It 'does not reuse an older successful backup while the newest run is still active' {
            $now=[DateTimeOffset]::Parse('2026-11-30T12:00:00Z')
            $old=@{id=$sessionId;jobId=$jobId;creationTime=$now.AddHours(-3).ToString('o');endTime=$now.AddHours(-2).ToString('o');state='Stopped';sessionType='BackupJob';result=@{result='Success';isCanceled=$false}}
            $active=@{id='99999999-9999-9999-9999-999999999999';jobId=$jobId;creationTime=$now.AddMinutes(-30).ToString('o');state='Working';sessionType='BackupJob'}
            $v=Test-VbrSessionPolicy @($old,$active) @($jobId) Outcome -Now $now
            $v.Status|Should -Be 'Investigate'
            $v.Measured[0].ItemStatus|Should -Be 'Investigate'
            $v.Measured[0].Result|Should -BeNullOrEmpty
        }
    }
}
