function InvokeVbrMultiObjectTests {
    Describe 'Per-item verdicts for multiple expected resources (synthetic offline evidence)' {
        BeforeAll {
            . "$PSScriptRoot/../../../pack/helpers/20.Capabilities.ps1"
            . "$PSScriptRoot/../../../pack/helpers/30.Controls.ps1"
            . "$PSScriptRoot/../../../pack/helpers/35.Reporting.ps1"
            . "$PSScriptRoot/../../../pack/helpers/36.Presentation.ps1"
            $script:a = '11111111-1111-1111-1111-111111111111'
            $script:b = '22222222-2222-2222-2222-222222222222'
            $script:c = '33333333-3333-3333-3333-333333333333'
            $script:now = [DateTimeOffset]::Parse('2026-11-30T12:00:00Z')
        }
        It 'keeps healthy, below-threshold and unresolved repository states separate' {
            $states = @(
                @{id=$a;isOnline=$true;isOutOfDate=$false;capacityGB=100;freeGB=50},
                @{id=$b;isOnline=$true;isOutOfDate=$false;capacityGB=100;freeGB=10},
                @{id=$c;isOnline=$null;isOutOfDate=$false;capacityGB=$null;freeGB=$null}
            )
            $v = Test-VbrRepositoryPolicy $states @($a,$b,$c) Capacity
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Investigate'
            $v.Measured[2].FreeGB | Should -BeNullOrEmpty
            (Test-VbrRepositoryPolicy @($states[0],$states[2]) @($a,$c) Capacity).Status | Should -Be 'Investigate'
            (Test-VbrRepositoryPolicy @($states[0]) @($a) Capacity).Status | Should -Be 'Pass'
            $partial = Test-VbrRepositoryPolicy @($states[0]) @($a,$b) Capacity
            $partial.Status | Should -Be 'Investigate'
            $partial.Measured | Should -BeNullOrEmpty
        }
        It 'correlates multiple jobs from the ordered dictionaries returned by the REST parser' {
            $firstObject='44444444-4444-4444-4444-444444444444'
            $secondObject='55555555-5555-5555-5555-555555555555'
            $backupIds=@('66666666-6666-6666-6666-666666666666','77777777-7777-7777-7777-777777777777','88888888-8888-8888-8888-888888888888')
            $backups=@([ordered]@{id=$backupIds[0];jobId=$a},[ordered]@{id=$backupIds[1];jobId=$b},[ordered]@{id=$backupIds[2];jobId=$c})
            $stamp=$now.AddHours(-1).ToString('o')
            $points=@{}
            $points[$firstObject]=@([ordered]@{backupId=$backupIds[0];creationTime=$stamp},[ordered]@{backupId=$backupIds[1];creationTime=$stamp})
            $points[$secondObject]=@([ordered]@{backupId=$backupIds[2];creationTime=$stamp})
            $verdict=Test-VbrRestorePointFreshness $backups $points @($a,$b,$c) @($firstObject,$secondObject) 26 $now
            $verdict.Status|Should -Be 'Pass'
            $verdict.Measured.Count|Should -Be 2
            ($verdict.Measured.ItemStatus -join ',')|Should -Be 'Pass,Pass'
            $verdict.Measured[0].JobIds.Count|Should -Be 2
        }
        It 'renders compact weekday grids without treating missing evidence as unscheduled' {
            ((Get-VbrFindingWeekdayGrid -Days @('Monday','Friday')) -join "`n") | Should -Match '\| ✅ \| ❌ \| ❌ \| ❌ \| ✅ \| ❌ \| ❌ \|'
            ((Get-VbrFindingWeekdayGrid -Days @()) -join "`n") | Should -Match '\| 🔎 \| 🔎 \| 🔎 \| 🔎 \| 🔎 \| 🔎 \| 🔎 \|'
            ((Get-VbrFindingWeekdayGrid -Days @('Monday') -Required) -join "`n") | Should -Match '\| ✅ \| — \| — \| — \| — \| — \| — \|'
        }
        It 'keeps matching current and required fields in the same order' {
            $policy=@{MinimumRetentionDays=14;MinimumRestorePoints=14;MinimumConfigurationBackupRestorePoints=14;RequiredConfigurationBackupDays=@('Monday');RequiredJobBackupDays=@('Monday')}
            foreach($control in @('2002','2010','2011','2003','2012')) {
                $current=@(Get-VbrFindingCurrentLines $control ([pscustomobject]@{Value=14;Unit='Days';ScheduledDays=@('Monday')}) ([pscustomobject]@{Status='Pass'}))
                $required=@(Get-VbrFindingRequiredLines $control $policy '')
                $currentLabels=@($current|Where-Object {$_ -match '^- [^:]+:'}|ForEach-Object {($_ -split ':',2)[0]})
                $requiredLabels=@($required|Where-Object {$_ -match '^- [^:]+:'}|ForEach-Object {($_ -split ':',2)[0]})
                (($currentLabels|Where-Object {$_ -in $requiredLabels}) -join ',') | Should -Be ($requiredLabels -join ',')
            }
        }
        It 'uses both free-space thresholds independently on repositories' {
            $states = @(
                @{id=$a;isOnline=$true;isOutOfDate=$false;capacityGB=1000;freeGB=30},
                @{id=$b;isOnline=$true;isOutOfDate=$false;capacityGB=100;freeGB=18}
            )
            $v = Test-VbrRepositoryPolicy $states @($a,$b) Capacity 15 20
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Fail,Fail'
        }
        It 'distinguishes job retention, unit mismatch and unsupported capability without invented values' {
            $jobs = @(
                [pscustomobject]@{Id=$a;Family='VMware';Retention=@{State='Supported';Value=20;Unit='Days'}},
                [pscustomobject]@{Id=$b;Family='VMware';Retention=@{State='Supported';Value=5;Unit='Days'}},
                [pscustomobject]@{Id=$c;Family='VMware';Retention=@{State='Supported';Value=14;Unit='RestorePoints'}}
            )
            $v = Test-VbrJobPolicy $jobs @($a,$b,$c) Days 14
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Fail'
            $v.Measured[2].Unit | Should -Be 'RestorePoints'
            $jobs[2].Retention = @{State='Unknown';Value=$null;Unit=$null}
            $v = Test-VbrJobPolicy $jobs @($a,$b,$c) Days 14
            $v.Measured[2].ItemStatus | Should -Be 'Investigate'
            $v.Measured[2].Value | Should -BeNullOrEmpty
            $jobs[1].Retention.Value = 20
            (Test-VbrJobPolicy $jobs @($a,$b,$c) Days 14).Status | Should -Be 'Investigate'
        }
        It 'preserves known disabled encryption and daily flags alongside unknown jobs' {
            $jobs = @(
                [pscustomobject]@{Id=$a;Family='VMware';Encryption=@{State='Supported';Value=$true};Daily=@{State='Supported';Value=$true};Automatic=@{State='Supported';Value=$true};Disabled=@{State='Supported';Value=$false};ScheduleDays=@{State='Supported';Days=@('Monday','Tuesday')}},
                [pscustomobject]@{Id=$b;Family='VMware';Encryption=@{State='Supported';Value=$false};Daily=@{State='Supported';Value=$true};Automatic=@{State='Supported';Value=$false};Disabled=@{State='Unknown';Value=$null};ScheduleDays=@{State='Unknown';Days=@()}},
                [pscustomobject]@{Id=$c;Family='VMware';Encryption=@{State='Unknown';Value=$null};Daily=@{State='Unknown';Value=$null};Automatic=@{State='Unknown';Value=$null};Disabled=@{State='Unknown';Value=$null};ScheduleDays=@{State='Unknown';Days=@()}}
            )
            $encryption = Test-VbrJobPolicy $jobs @($a,$b,$c) Encryption
            $encryption.Status | Should -Be 'Fail'
            ($encryption.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Investigate'
            $encryption.Measured[2].Value | Should -BeNullOrEmpty
            $daily = Test-VbrJobPolicy $jobs @($a,$b,$c) Daily -RequiredDays @('Monday','Tuesday')
            $daily.Status | Should -Be 'Fail'
            ($daily.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Investigate'
            $daily.Measured[1].Automatic | Should -BeFalse
            $daily.Measured[1].ScheduledDays | Should -HaveCount 0
            $jobs[2].Family = 'Unknown'
            (Test-VbrJobPolicy $jobs @($a,$b,$c) Encryption).Measured[2].ItemStatus | Should -Be 'Investigate'
        }
        It 'requires a complete nonempty all-day-based set to skip migration and preserves failures in mixed mode sets' {
            $jobs=@(
                [pscustomobject]@{Id=$a;Family='AgentWindows';Retention=@{State='Supported';Unit='Days';Value=3}},
                [pscustomobject]@{Id=$b;Family='VMware';Retention=@{State='Supported';Unit='Days';Value=14}},
                [pscustomobject]@{Id=$c;Family='HyperV';Retention=@{State='Supported';Unit='Days';Value=90}})
            (Test-VbrJobPolicy $jobs @($a,$b,$c) DayRetentionMode).Status|Should -Be 'Skipped'
            (Test-VbrJobPolicy $jobs @($a,$b,$c) Days 14).Status|Should -Be 'Fail'
            $jobs[2].Retention=@{State='Supported';Unit='RestorePoints';Value=9999}
            $v=Test-VbrJobPolicy $jobs @($a,$b,$c) DayRetentionMode 9999
            $v.Status|Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',')|Should -Be 'Pass,Pass,Fail'
            $jobs[1].Retention=@{State='Unknown';Unit=$null;Value=$null}
            $v=Test-VbrJobPolicy $jobs @($a,$b,$c) DayRetentionMode
            $v.Status|Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',')|Should -Be 'Pass,Investigate,Fail'
            $jobs[2].Retention=@{State='Supported';Unit='Days';Value=90}
            (Test-VbrJobPolicy $jobs @($a,$b,$c) DayRetentionMode).Status|Should -Be 'Investigate'
            (Test-VbrJobPolicy $jobs @($a,$b,$c,'99999999-9999-9999-9999-999999999999') DayRetentionMode).Status|Should -Be 'Investigate'
            (Test-VbrJobPolicy @() @() DayRetentionMode).Status|Should -Be 'Investigate'
        }
        It 'reports every application-aware setting as advisory with no inferred workload applicability' {
            $jobs = @(
                [pscustomobject]@{Id=$a;Family='VMware';ApplicationAware=@{State='Supported';Value=$true}},
                [pscustomobject]@{Id=$b;Family='VMware';ApplicationAware=@{State='Supported';Value=$false}},
                [pscustomobject]@{Id=$c;Family='VMware';ApplicationAware=@{State='Supported';Value=$true}}
            )
            $v = Test-VbrJobPolicy $jobs @($a,$b,$c) ApplicationAware -ClassifiedJobIds @($a)
            $v.Status | Should -Be 'Investigate'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Investigate,Investigate,Investigate'
            $v.Measured[1].Classified | Should -BeFalse
            $v.Measured[1].Value | Should -BeFalse
        }
        It 'distinguishes fresh, stale and missing correlated protected objects' {
            $backups = @(@{id=$a;jobId=$a})
            $points = @{}
            $points[$a] = @(@{backupId=$a;creationTime=$now.AddHours(-1).ToString('o')})
            $points[$b] = @(@{backupId=$a;creationTime=$now.AddHours(-30).ToString('o')})
            $points[$c] = @()
            $v = Test-VbrRestorePointFreshness $backups $points @($a) @($a,$b,$c) 26 -Now $now
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Investigate'
            $v.Measured[0].JobIds | Should -Contain $a
            $v.Measured[2].PointTime | Should -BeNullOrEmpty
            (Test-VbrRestorePointFreshness $backups $points @($a) @($a,$c) 26 -Now $now).Status | Should -Be 'Investigate'
        }
        It 'distinguishes latest successful, failed, canceled and warning session outcomes' {
            $sessions = @(
                @{id='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';jobId=$a;creationTime=$now.AddHours(-3).ToString('o');endTime=$now.AddHours(-2).ToString('o');state='Stopped';sessionType='BackupJob';result=@{result='Success';isCanceled=$false}},
                @{id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';jobId=$b;creationTime=$now.AddHours(-3).ToString('o');endTime=$now.AddHours(-2).ToString('o');state='Stopped';sessionType='BackupJob';result=@{result='Failed';isCanceled=$false}},
                @{id='cccccccc-cccc-cccc-cccc-cccccccccccc';jobId=$c;creationTime=$now.AddHours(-3).ToString('o');endTime=$now.AddHours(-2).ToString('o');state='Stopped';sessionType='BackupJob';result=@{result='Warning';isCanceled=$false}}
            )
            $v = Test-VbrSessionPolicy $sessions @($a,$b,$c) Outcome -Now $now
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Investigate'
            $v = Test-VbrSessionPolicy $sessions @($a,$b,$c) Outcome -WarningHandling Fail -Now $now
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Fail'
            $sessions[1].result = @{result='Success';isCanceled=$true}
            (Test-VbrSessionPolicy $sessions @($a,$b,$c) Outcome -Now $now).Measured[1].ItemStatus | Should -Be 'Fail'
            (Test-VbrSessionPolicy @($sessions[0]) @($a,$b) Outcome -Now $now).Measured[1].ItemStatus | Should -Be 'Investigate'
        }
        It 'keeps distinct active session rows and no-active history separate' {
            $sessions = @(
                @{id='aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa';jobId=$a;creationTime=$now.AddHours(-1).ToString('o');state='Working';sessionType='BackupJob'},
                @{id='bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb';jobId=$a;creationTime=$now.AddHours(-13).ToString('o');state='Working';sessionType='BackupJob'},
                @{id='cccccccc-cccc-cccc-cccc-cccccccccccc';jobId=$b;creationTime=$now.AddHours(-3).ToString('o');endTime=$now.AddHours(-2).ToString('o');state='Stopped';sessionType='BackupJob';result=@{result='Success';isCanceled=$false}}
            )
            $v = Test-VbrSessionPolicy $sessions @($a,$b) Running -Now $now
            $v.Status | Should -Be 'Fail'
            ($v.Measured.ItemStatus -join ',') | Should -Be 'Pass,Fail,Pass'
            $v.Measured[0].SessionId | Should -Not -Be $v.Measured[1].SessionId
            $v.Measured[2].NoActiveSessions | Should -BeTrue
            $none = Test-VbrSessionPolicy @($sessions[2]) @($b) Running -Now $now
            $none.Status | Should -Be 'Pass'
            $none.Reason | Should -Match 'No active backup sessions'
            $none.Measured[0].ItemStatus | Should -Be 'Pass'
        }
        It 'renders each measured outcome rather than assigning the aggregate icon to every row' {
            $states = @(
                @{id=$a;isOnline=$true;isOutOfDate=$false},
                @{id=$b;isOnline=$false;isOutOfDate=$false},
                @{id=$c;isOnline=$null;isOutOfDate=$false}
            )
            $v = Test-VbrRepositoryPolicy $states @($a,$b,$c) Online
            $v | Add-Member -NotePropertyName Control -NotePropertyValue '1002'
            $text = ConvertTo-VbrVerdictMarkdown $v
            $text | Should -Match '\| Repository \| Result \| Availability \| Components \|'
            $text | Should -Match '11111111-1111-1111-1111-111111111111` \| ✅ Passed'
            $text | Should -Match '22222222-2222-2222-2222-222222222222` \| ❌ Failed'
            $text | Should -Match '33333333-3333-3333-3333-333333333333` \| 🔎 Investigate'
        }
        It 'renders covered UTC dates and the configured window as separate bullets' {
            $row=[pscustomobject]@{CoveredDayCount=2;WindowStart=[DateTimeOffset]'2026-11-28T00:00:00Z';WindowEnd=[DateTimeOffset]'2026-11-30T00:00:00Z'}
            $v=New-VbrVerdict Fail 'A required date is missing.'
            $v|Add-Member Policy @{RequiredRecoveryDays=3}
            $lines=Get-VbrFindingCurrentLines '3007' $row $v
            $lines[1]|Should -Be '- Covered complete UTC dates: **2**'
            $lines[2]|Should -Be '- UTC window: **2026-11-28 to 2026-11-30 UTC**'
        }
        It 'renders one comparison row per retention item with paired current and required columns' {
            $v=New-VbrVerdict Fail 'Retention below minimum.' @($a,$b) @([pscustomobject]@{Id=$a;Unit='Days';Value=14;ItemStatus='Fail'},[pscustomobject]@{Id=$b;Unit='Days';Value=28;ItemStatus='Pass'})
            $v|Add-Member Control '2010';$v|Add-Member Policy @{MinimumRetentionDays=21};$v|Add-Member JobNames @{$a='Short | job';$b='Other job'}
            $text=ConvertTo-VbrReadableFinding $v
            $text|Should -Match '\| Job \| Result \| Retention \|'
            $text|Should -Match '❌ Failed \| \*\*14 days\*\*'
            $text|Should -Match '✅ Passed \| \*\*28 days\*\*'
            $text|Should -Match '\| \*\*Required state\*\* \| — \| at least \*\*21 days\*\*'
            $text|Should -Match 'Short \\\| job'
            $text|Should -Match 'Full identifiers'
            $text|Should -Not -Match '<br>'
        }
        It 'places required state first and repeats the complete table header every 20 measured jobs' {
            foreach($count in @(2,20,21,41)){
                $rows=@(1..$count|ForEach-Object{
                    [pscustomobject]@{Id=('{0:x8}-1111-1111-1111-111111111111' -f $_);Unit='Days';Value=14;ItemStatus='Pass'}
                })
                $v=New-VbrVerdict Pass 'All selected jobs are current.' @($rows.Id) $rows
                $v|Add-Member Control '2010';$v|Add-Member Policy @{MinimumRetentionDays=14}
                $names=@{};$names[$rows[0].Id]='Named | [link](https://invalid.example)'
                $v|Add-Member JobNames $names
                $text=ConvertTo-VbrReadableFinding $v
                $tables=@([regex]::Split($text,'(?m)(?=^\| Job \| Result \| Retention \|)')|Where-Object{$_ -match '^\| Job \| Result \| Retention \|'})
                $tables.Count|Should -Be ([math]::Ceiling($count/20))
                foreach($table in $tables){
                    $lines=@($table -split "`n"|Where-Object{$_.StartsWith('|')})
                    $lines[1]|Should -Be '| --- | --- | --- |'
                    $lines[2]|Should -Be '| **Required state** | — | at least **14 days** |'
                    @($lines|Where-Object{$_ -match '✅ Passed'}).Count|Should -BeLessOrEqual 20
                    $width=([regex]::Split($lines[0],'(?<!\\)\|')).Count
                    foreach($line in $lines){([regex]::Split($line,'(?<!\\)\|')).Count|Should -Be $width}
                }
                @($text -split "`n"|Where-Object{$_ -match '✅ Passed'}).Count|Should -Be $count
                $text|Should -Match 'Named \\\|'
                $text|Should -Not -Match '\]\(https://invalid.example\)'
            }
        }
        It 'keeps design-control guidance first across a 21-job comparison' {
            $rows=@(1..21|ForEach-Object{
                [pscustomobject]@{Id=('{0:x8}-1111-1111-1111-111111111111' -f $_);ItemStatus='Investigate';TagCount=0;ExplicitCount=0;ContainerCount=0;UnknownCount=1;ExcludedVmCount=0;ExcludedDiskCount=0;Family='VMware'}
            })
            $v=New-VbrVerdict Investigate 'Selector evidence is incomplete.' @($rows.Id) $rows
            $v|Add-Member Control '2014'
            $text=ConvertTo-VbrReadableFinding $v
            @($text -split "`n"|Where-Object{$_ -eq '| Job | Result | Tag inclusions | Explicit VM/template inclusions | Other selectors | Unresolved selectors | Excluded VMs/disks | Applicability |'}).Count|Should -Be 2
            @($text -split "`n"|Where-Object{$_ -match '^\| \*\*Required state\*\*'}).Count|Should -Be 2
            $text|Should -Match '(?s)\| \*\*Required state\*\*.*00000001-1111-1111-1111-111111111111'
            @($text -split "`n"|Where-Object{$_ -match '🔎 Investigate'}).Count|Should -Be 21
        }
        It 'shows migration guidance and no-active-session evidence truthfully inside comparison tables' {
            $v=New-VbrVerdict Fail 'Upgrade required.' @($a,$b) @([pscustomobject]@{Id=$a;Unit='Days';Value=14;ItemStatus='Pass'},[pscustomobject]@{Id=$b;Unit='RestorePoints';Value=28;ItemStatus='Fail'})
            $v|Add-Member Control '2011';$v|Add-Member Policy @{MinimumRestorePoints=14}
            $text=ConvertTo-VbrReadableFinding $v
            $text|Should -Match 'Upgrade required'
            $text|Should -Match '\*\*28 restore points\*\* \*Upgrade to day-based retention\*'
            $text|Should -Not -Match '14 days.*Not comparable'
            $v=New-VbrVerdict Pass 'No active sessions.' @($a,$b) @([pscustomobject]@{Id=$a;NoActiveSessions=$true;ItemStatus='Pass'},[pscustomobject]@{Id=$b;NoActiveSessions=$true;ItemStatus='Pass'})
            $v|Add-Member Control '3003';$v|Add-Member Policy @{MaximumRunningSessionHours=12}
            (ConvertTo-VbrReadableFinding $v)|Should -Match 'No active backup sessions'
        }
        It 'does not invent a protected-object role or a job for an uncorrelated table row' {
            $v=New-VbrVerdict Investigate 'Correlation missing.' @($a,$b) @([pscustomobject]@{Id=$a;JobIds=@($c);AgeHours=1;ItemStatus='Pass'},[pscustomobject]@{Id=$b;ItemStatus='Investigate'})
            $v|Add-Member Control '3001';$v|Add-Member Policy @{MaximumRestorePointAgeHours=26}
            $text=ConvertTo-VbrReadableFinding $v
            $text|Should -Match 'Expected identifier:.*22222222-2222-2222-2222-222222222222.*🔎 Investigate'
            $text|Should -Not -Match 'Identifier not available'
            $text|Should -Not -Match 'Protected object:.*22222222-2222-2222-2222-222222222222'
        }
        It 'keeps cancellation and weekday evidence visible in comparison cells' {
            $v=New-VbrVerdict Fail 'Canceled.' @($a,$b) @([pscustomobject]@{Id=$a;Result='Success';Canceled=$true;ItemStatus='Fail'},[pscustomobject]@{Id=$b;Result='Success';Canceled=$false;ItemStatus='Pass'})
            $v|Add-Member Control '3002';$v|Add-Member Policy @{WarningHandling='Investigate'}
            (ConvertTo-VbrReadableFinding $v)|Should -Match '❌ Failed \| \*\*Success\*\* \| \*\*Yes\*\*'
            $v=New-VbrVerdict Pass 'Schedules valid.' @($a,$b) @([pscustomobject]@{Id=$a;Value=$true;Automatic=$true;Disabled=$false;ScheduledDays=@('Monday');ItemStatus='Pass'},[pscustomobject]@{Id=$b;Value=$true;Automatic=$true;Disabled=$false;ScheduledDays=@('Monday');ItemStatus='Pass'})
            $v|Add-Member Control '2012';$v|Add-Member Policy @{RequiredJobBackupDays=@('Monday')}
            $text=ConvertTo-VbrReadableFinding $v
            $text|Should -Match '\| Mo \| Tu \|'
            $text|Should -Match '\| ✅ \| ❌ \| ❌'
            $text|Should -Match '\| \*\*Required state\*\*'
        }
        It 'omits zero unresolved counts and redundant setting and warning labels' {
            (Get-VbrFindingUsefulReason 'Known failure. Unresolved objects=0.')|Should -Be 'Known failure.'
            (Get-VbrFindingUsefulReason 'Known failure. Unresolved objects=2.')|Should -Match 'objects=2'
            $v=New-VbrVerdict Fail 'Health disabled. Unresolved objects=0.' @($a,$b) @([pscustomobject]@{Id=$a;Value=$false;ItemStatus='Fail'},[pscustomobject]@{Id=$b;Value=$true;ItemStatus='Pass'})
            $v|Add-Member Control '2013';$v|Add-Member Policy @{}
            $text=ConvertTo-VbrReadableFinding $v
            $text|Should -Not -Match 'Setting:|Unresolved objects=0'
            ((Get-VbrFindingRequiredLines '3002' @{WarningHandling='Investigate'} '')-join ' ')|Should -Not -Match 'Warning handling'
        }
        It 'uses a shared required-state row and dedicated columns for every multi-item control' {
            $policy=@{MinimumRetentionDays=21;MinimumRestorePoints=14;MaximumRestorePointAgeHours=26;MaximumRunningSessionHours=12;WarningHandling='Investigate'}
            foreach($control in @('1002','2010','2011','2013','3001','3002','3003','4010','4011')){
                $rows=@([pscustomobject]@{Id=$a;Value=14;Unit='Days';ItemStatus='Pass';Online=$true;OutOfDate=$false},[pscustomobject]@{Id=$b;Value=28;Unit='Days';ItemStatus='Investigate';Online=$null;OutOfDate=$false})
                $v=New-VbrVerdict Investigate 'Evidence is partial.' @($a,$b) $rows
                $v|Add-Member Control $control;$v|Add-Member Policy $policy
                $text=ConvertTo-VbrReadableFinding $v
                $label=if($control -eq '4011'){'Review guidance'}else{'Required state'}
                $text|Should -Match ('\| \*\*'+$label+'\*\* \|')
                $text|Should -Not -Match '\| Current state \| Required state \|'
                $text|Should -Not -Match '\| Current retention \| Required retention \|'
                @($text -split "`n"|Where-Object{$_ -match ('^\| \*\*'+$label+'\*\*')}).Count|Should -Be 1
                $table=@($text -split "`n"|Where-Object{$_.StartsWith('|')})
                $width=([regex]::Split($table[0],'(?<!\\)\|')).Count
                foreach($line in $table){([regex]::Split($line,'(?<!\\)\|')).Count|Should -Be $width}
            }
        }
    }
}
