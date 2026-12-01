function InvokeVbrRestoreHistoryTests {
    Describe 'Actual protected-object restore-point history (offline)' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            $script:job1 = '11111111-1111-1111-1111-111111111111'
            $script:job2 = '22222222-2222-2222-2222-222222222222'
            $script:otherJob = '33333333-3333-3333-3333-333333333333'
            $script:object1 = '44444444-4444-4444-4444-444444444444'
            $script:object2 = '55555555-5555-5555-5555-555555555555'
            $script:backup1 = '66666666-6666-6666-6666-666666666666'
            $script:backup2 = '77777777-7777-7777-7777-777777777777'
            $script:backupOther = '88888888-8888-8888-8888-888888888888'
            $script:now = [DateTimeOffset]::Parse('2026-12-01T12:00:00Z')
            $script:backups = @([ordered]@{id=$backup1;jobId=$job1},[ordered]@{id=$backup2;jobId=$job2},[ordered]@{id=$backupOther;jobId=$otherJob})
            function New-HistoryPoints {
                param([int]$Count, [string]$BackupId = $script:backup1, [int]$Days = 1)
                @(for ($i = 0; $i -lt $Count; $i++) {
                    [ordered]@{id=([guid]::NewGuid().ToString('D'));backupId=$BackupId;
                        creationTime=$script:now.AddDays(-1 - ($i % $Days)).ToString('o')}
                })
            }
            function Test-History {
                param([hashtable]$Points, [string]$Check = 'Count', $Count = 14, $Days = 0,
                    [string[]]$Jobs = @($script:job1), [string[]]$Objects = @($script:object1),
                    [object[]]$BackupRecords = $script:backups)
                Test-VbrRestorePointHistory -Backups $BackupRecords -PointsByObject $Points -ExpectedJobIds $Jobs `
                    -ExpectedProtectedObjectIds $Objects -Check $Check -MinimumAvailableRestorePoints $Count `
                    -RequiredRecoveryDays $Days -Now $script:now
            }
        }
        It 'counts 14 actual distinct points on one day independently of days-based retention' {
            $v = Test-History @{ $object1 = (New-HistoryPoints 14) }
            $v.Status | Should -Be 'Pass'
            $v.Measured[0].AvailablePointCount | Should -Be 14
            $v.Measured[0].BestJobId | Should -Be $job1
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Daily 14 3).Status | Should -Be 'Fail'
        }
        It 'never combines 7 points from each of two jobs into a count of 14' {
            $points = @{ $object1 = @((New-HistoryPoints 7 $backup1) + (New-HistoryPoints 7 $backup2)) }
            $v = Test-History $points Count 14 0 @($job1,$job2)
            $v.Status | Should -Be 'Fail'
            $v.Measured[0].HistoryCounts | Should -HaveCount 2
            $v.Measured[0].AvailablePointCount | Should -Be 7
            $v.Measured[0].BestJobId | Should -Be $job1
        }
        It 'uses each complete UTC date before today, excludes today, and converts offsets to UTC' {
            $points = New-HistoryPoints 3 $backup1 3
            $points[0].creationTime = '2026-12-01T00:30:00+14:00' # November 30 UTC
            $v = Test-History @{ $object1 = $points } Daily 14 3
            $v.Status | Should -Be 'Pass'
            $v.Measured[0].CoveredDayCount | Should -Be 3
            $v.Measured[0].WindowStart | Should -Be ([DateTimeOffset]::Parse('2026-11-28T00:00:00Z'))
            $v.Measured[0].WindowEnd | Should -Be ([DateTimeOffset]::Parse('2026-11-30T00:00:00Z'))
            $points[2].creationTime = '2026-12-01T00:01:00Z'
            (Test-History @{ $object1 = $points } Daily 14 3).Status | Should -Be 'Fail'
        }
        It 'treats zero or invalid daily requirements as unconfigured' {
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Daily 14 0).Status | Should -Be 'Investigate'
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Daily 14 366).Status | Should -Be 'Investigate'
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Count 0).Status | Should -Be 'Investigate'
        }
        It 'keeps UTC daily coverage distinct from local DST scheduling and midnight jitter' {
            $points=New-HistoryPoints 2
            $points[0].creationTime='2026-10-25T00:30:00+01:00'
            $points[1].creationTime='2026-10-26T00:30:00+00:00'
            $v=Test-VbrRestorePointHistory -Backups $backups -PointsByObject @{$object1=$points} -ExpectedJobIds @($job1) -ExpectedProtectedObjectIds @($object1) -Check Daily -RequiredRecoveryDays 2 -Now ([DateTimeOffset]'2026-10-27T12:00:00Z')
            $v.Status|Should -Be 'Fail';$v.Measured[0].CoveredDayCount|Should -Be 1
            $points[0].creationTime='2026-11-30T00:01:00Z';$points[1].creationTime='2026-11-30T23:59:00Z'
            (Test-History @{$object1=$points} Daily 2 2).Status|Should -Be 'Fail'
            (Test-History @{$object1=$points} Count 2).Status|Should -Be 'Pass'
        }
        It 'does not index missing history and ignores malformed IDs from known unrelated jobs' {
            (Test-VbrRestorePointHistory -Backups $backups -PointsByObject $null -ExpectedJobIds @($job1) -ExpectedProtectedObjectIds @($object1) -Check Count -Now $now).Status|Should -Be 'Investigate'
            $other=@{id='invalid-out-of-scope';backupId=$backupOther;creationTime='bad'}
            (Test-History @{$object1=@((New-HistoryPoints 14)+$other)}).Status|Should -Be 'Pass'
        }
        It 'marks malformed or future evidence in the same job unknown despite 14 clean points' {
            foreach ($stamp in @('invalid','2026-12-02T00:00:00Z','2026-11-30T12:00:00')) {
                $points = @((New-HistoryPoints 14) + (New-HistoryPoints 1))
                $points[-1].creationTime = $stamp
                $v = Test-History @{ $object1 = $points }
                $v.Status | Should -Be 'Investigate'
                $v.Measured[0].AvailablePointCount | Should -BeNullOrEmpty
                $v.Measured[0].HistoryCounts[0].PointCount | Should -BeNullOrEmpty
            }
        }
        It 'keeps a clean passing job passed even when a different job history is unknown' {
            $bad = @(New-HistoryPoints 2 $backup2)
            $bad[0].creationTime = 'missing'
            $v = Test-History @{ $object1 = @((New-HistoryPoints 14) + $bad) } Count 14 0 @($job1,$job2)
            $v.Status | Should -Be 'Pass'
            $v.Measured[0].BestJobId | Should -Be $job1
            $v.Measured[0].HistoryCounts[1].ItemStatus | Should -Be 'Investigate'
        }
        It 'investigates clean-below with unknown, but fails when all histories are clean-below' {
            $bad = @(New-HistoryPoints 2 $backup2)
            $bad[0].creationTime = 'missing'
            (Test-History @{ $object1 = @((New-HistoryPoints 7) + $bad) } Count 14 0 @($job1,$job2)).Status | Should -Be 'Investigate'
            (Test-History @{ $object1 = @((New-HistoryPoints 7) + (New-HistoryPoints 7 $backup2)) } Count 14 0 @($job1,$job2)).Status | Should -Be 'Fail'
        }
        It 'investigates unknown backup IDs and duplicate point identities case insensitively' {
            $unknown = New-HistoryPoints 1 '99999999-9999-9999-9999-999999999999'
            (Test-History @{ $object1 = @((New-HistoryPoints 14) + $unknown) }).Status | Should -Be 'Investigate'
            $points = New-HistoryPoints 14
            $points[1].id = $points[0].id.ToUpperInvariant()
            (Test-History @{ $object1 = $points }).Status | Should -Be 'Investigate'
        }
        It 'ignores a known unrelated job but investigates invalid or duplicated referenced backups' {
            $v = Test-History @{ $object1 = @((New-HistoryPoints 14) + (New-HistoryPoints 1 $backupOther)) }
            $v.Status | Should -Be 'Pass'
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Count 14 0 @($job1) @($object1) @($backups + @([ordered]@{id=$backup1.ToUpperInvariant();jobId=$job1}))).Status | Should -Be 'Investigate'
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Count 14 0 @($job1) @($object1) @(@{id='bad';jobId=$job1})).Status | Should -Be 'Investigate'
        }
        It 'does not let unrelated orphaned backups invalidate a clean expected history' {
            $orphan=@{id='99999999-9999-9999-9999-999999999999';jobId=$null}
            $records=@($backups)+@($orphan,@{id='bad-unrelated-id';jobId=$null})
            (Test-History @{$object1=(New-HistoryPoints 14)} Count 14 0 @($job1) @($object1) $records).Status|Should -Be 'Pass'
            $points=@((New-HistoryPoints 14)+(New-HistoryPoints 1 $orphan.id))
            (Test-History @{$object1=$points} Count 14 0 @($job1) @($object1) $records).Status|Should -Be 'Investigate'
        }
        It 'bounds and deduplicates protected-object scope without returning raw invalid IDs' {
            $ids = @(1..100 | ForEach-Object { '{0:x8}-0000-0000-0000-000000000000' -f $_ })
            $scope = Get-VbrProtectedObjectScope @($ids + $ids[0].ToUpperInvariant())
            $scope.Verdict | Should -BeNullOrEmpty
            $scope.Ids | Should -HaveCount 100
            (Get-VbrProtectedObjectScope @($ids + 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa')).Verdict.Status | Should -Be 'Investigate'
            $invalid = Get-VbrProtectedObjectScope @('SENTINEL_PRIVATE_BAD_ID')
            $invalid.Verdict.Status | Should -Be 'Investigate'
            ($invalid.Verdict | ConvertTo-Json) | Should -Not -Match 'SENTINEL_PRIVATE_BAD_ID'
        }
        It 'prioritizes a known failing object over unresolved objects and missing job coverage' {
            $v = Test-History @{ $object1 = (New-HistoryPoints 7); $object2 = @() } Count 14 0 @($job1,$job2) @($object1,$object2)
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Fail,Investigate'
            $v.Reason | Should -Match 'unresolved objects=1'
        }
        It 'requires a valid correlated point for every expected job and never calls zero points a failure' {
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Count 14 0 @($job1,$job2)).Status | Should -Be 'Investigate'
            (Test-History @{ $object1 = @() }).Status | Should -Be 'Investigate'
            (Test-History @{ $object1 = (New-HistoryPoints 14) } Count 14 0 @($job1) @($object1) @()).Status | Should -Be 'Investigate'
        }
    }
}
