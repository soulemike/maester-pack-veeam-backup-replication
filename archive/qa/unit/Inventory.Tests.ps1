function InvokeVbrInventoryTests {
    Describe 'Read-only user inventory and scope discovery' {
        BeforeAll {
            $root=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
            function New-InventoryTestModule {
                New-Module -Name VbrInventoryTest -ArgumentList $root -ScriptBlock {
                    param($root)
                    . "$root/helpers/00.Foundation.ps1"
                    . "$root/helpers/10.Transport.ps1"
                    . "$root/helpers/20.Capabilities.ps1"
                    . "$root/helpers/25.Inventory.ps1"
                    . "$root/helpers/29.IdentityReview.ps1"
                    . "$root/helpers/30.Controls.ps1"
                    . "$root/connectors/Vbr.ps1"
                    . "$root/public/Get-VbrInventory.ps1"
                    function Set-MtConnectionState {param($Service,$Value,$Account,$Tenant)$script:state=$Value}
                    function Get-MtConnectionState {param($Service)$script:state}
                    $script:VbrSession=@{Generation='fixture';ExpiresOn=[DateTimeOffset]::UtcNow.AddHours(1);Principal='synthetic';ServerIdentity='fixture';AccessToken='SENTINEL_ACCESS';RefreshToken='SENTINEL_REFRESH'}
                    $script:VbrScope=$null;$script:VbrInventoryActive=$false
                    $script:job='11111111-1111-1111-1111-111111111111';$script:repo='22222222-2222-2222-2222-222222222222'
                    $script:object='33333333-3333-3333-3333-333333333333';$script:backup='44444444-4444-4444-4444-444444444444'
                    $script:jobs=@(@{id=$job;name='Daily backup';type='WindowsAgentBackup';password='SENTINEL_PASSWORD'})
                    $script:repos=@(@{id=$repo;name='Repository';credentials='SENTINEL_PASSWORD'})
                    $script:backups=@(@{id=$backup;jobId=$job});$script:objects=@(@{id=$object;name='Protected machine';secret='SENTINEL_PASSWORD'})
                    $script:failures=@{};$script:objectsByBackup=@{};$script:calls=[collections.generic.List[string]]::new()
                    function Get-VbrAssessmentEvidence {
                        param($OperationId,$Parameters)
                        $script:calls.Add($OperationId)
                        if($OperationId -eq 'GetBackupObjects' -and $script:failures.ContainsKey($Parameters.id)){throw $script:failures[$Parameters.id]}
                        $data=switch($OperationId){GetAllJobs{$script:jobs}GetAllRepositories{$script:repos}GetAllBackups{$script:backups}GetBackupObjects{if($script:objectsByBackup.ContainsKey($Parameters.id)){$script:objectsByBackup[$Parameters.id]}else{$script:objects}}default{throw 'VBR.UnregisteredOperation'}}
                        [pscustomobject]@{Data=@($data);Complete=$true}
                    }
                    Set-VbrMaesterState
                    Export-ModuleMember -Function @() -Alias @() -Variable @()
                }
            }
        }
        BeforeEach {$script:module=New-InventoryTestModule}
        AfterEach {Remove-Module $module -ErrorAction SilentlyContinue}
        It 'lists jobs and repositories without selecting objects or exposing secrets' {
            & $module {
                $result=Get-VbrInventory
                $result.Jobs.Count|Should -Be 1;$result.Repositories.Count|Should -Be 1
                $result.ProtectedObjectsRequested|Should -BeFalse;$result.ProtectedObjects.Count|Should -Be 0
                ($script:calls -join ',')|Should -Be 'GetAllJobs,GetAllRepositories'
                ($result|ConvertTo-Json -Depth 8)|Should -Not -Match 'SENTINEL|AccessToken|HttpClient|password|credentials'
            }
        }
        It 'discovers scoped object IDs and merges the same object across backups and jobs' {
            & $module {
                $other='55555555-5555-5555-5555-555555555555'
                $script:jobs+=@(@{id=$other;name='Second job';type='WindowsAgentBackup'})
                $script:backups+=@(@{id='66666666-6666-6666-6666-666666666666';jobId=$other})
                $result=Get-VbrInventory -JobId @($job,$other)
                $result.Complete|Should -BeTrue;$result.ProtectedObjects.Count|Should -Be 1
                $result.ProtectedObjects[0].JobIds.Count|Should -Be 2
                $script:calls|Should -Not -Contain 'GetAllBackupObjects'
                $points=@{$result.ProtectedObjects[0].Id=@(@{id='77777777-7777-7777-7777-777777777777';backupId=$backup;creationTime='2026-11-30T12:00:00Z'})}
                $v=Test-VbrRestorePointHistory -Backups $script:backups -PointsByObject $points -ExpectedJobIds @($job) -ExpectedProtectedObjectIds @($result.ProtectedObjects[0].Id) -Check Daily -RequiredRecoveryDays 1 -Now ([DateTimeOffset]'2026-12-01T12:00:00Z')
                $v.Status|Should -Be 'Pass'
            }
        }
        It 'rejects disconnected, empty, null, invalid and invisible selections before unsafe use' {
            & $module {
                {Get-VbrInventory -JobId @()}|Should -Throw 'VBR.InventoryScopeRequired'
                {Get-VbrInventory -JobId $null}|Should -Throw 'VBR.InventoryScopeRequired'
                {Get-VbrInventory -JobId 'invalid'}|Should -Throw 'VBR.InvalidInventoryScope'
                $script:calls.Count|Should -Be 0
                {Get-VbrInventory -JobId '99999999-9999-9999-9999-999999999999'}|Should -Throw 'VBR.InventoryJobNotVisible'
                $script:state=$null;{Get-VbrInventory}|Should -Throw 'VBR.NotConnected'
            }
        }
        It 'reports lookup and object caps explicitly rather than silently claiming completeness' {
            & $module {
                $script:backups=@(1..33|ForEach-Object{@{id=('{0:x8}-0000-0000-0000-000000000000' -f $_);jobId=$job}})
                $result=Get-VbrInventory -JobId $job
                $result.BackupLookups|Should -Be 32;$result.Complete|Should -BeFalse
                $result.Warnings|Should -Contain 'Inventory.BackupLookupLimit'
                $script:backups=@(@{id=$backup;jobId=$job})
                $script:objects=@(1..101|ForEach-Object{@{id=('{0:x8}-0000-0000-0000-000000000000' -f $_);name='Object'}})
                $result=Get-VbrInventory -JobId $job
                $result.ProtectedObjects.Count|Should -Be 100;$result.Complete|Should -BeFalse
                $result.Warnings|Should -Contain 'Inventory.ProtectedObjectLimit'
            }
        }
        It 'marks per-backup collection problems incomplete and rethrows authentication/transport failures' {
            & $module {
                $script:failures[$backup]='VBR.DuplicateIdentity'
                $result=Get-VbrInventory -JobId $job
                $result.Complete|Should -BeFalse;$result.Warnings|Should -Contain 'Inventory.BackupObjectsIncomplete'
                $script:VbrInventoryActive|Should -BeFalse
                foreach($code in @('VBR.PermissionDenied','VBR.TransportFailure','VBR.RenewalFailed','VBR.RequestFailed','VBR.InvalidAuthenticationResponse','VBR.InvalidJson','VBR.UnsafeOrigin','VBR.UnregisteredOperation')){
                    $script:failures[$backup]=$code
                    {Get-VbrInventory -JobId $job}|Should -Throw $code
                    $script:VbrInventoryActive|Should -BeFalse
                }
            }
        }
        It 'sanitizes names and rejects duplicated identities within a single backup response' {
            & $module {
                (ConvertTo-VbrInventoryText ('x'*257))|Should -BeNullOrEmpty
                (ConvertTo-VbrInventoryText "unsafe`nname")|Should -BeNullOrEmpty
                (ConvertTo-VbrInventoryText ('unsafe'+[char]0x202e+'name'))|Should -BeNullOrEmpty
                $script:objects+=@($script:objects[0])
                $result=Get-VbrInventory -JobId $job
                $result.Complete|Should -BeFalse
                $result.Warnings|Should -Contain 'Inventory.BackupObjectsIncomplete'
            }
        }
        It 'preserves an object ID but does not choose a conflicting name across backup histories' {
            & $module {
                $second='55555555-5555-5555-5555-555555555555'
                $script:backups+=@(@{id=$second;jobId=$job})
                $script:objectsByBackup[$second]=@(@{id=$object;name='Different historical name'})
                $result=Get-VbrInventory -JobId $job
                $result.Complete|Should -BeTrue;$result.ProtectedObjects.Count|Should -Be 1
                $result.ProtectedObjects[0].Id|Should -Be $object
                $result.ProtectedObjects[0].Name|Should -BeNullOrEmpty
            }
        }
        It 'marks projected listing limits and rejects excessive selected jobs without network use' {
            & $module {
                $script:jobs=@(1..1001|ForEach-Object{@{id=('{0:x8}-0000-0000-0000-000000000000' -f $_);name='Job';type='WindowsAgentBackup'}})
                $result=Get-VbrInventory
                $result.Jobs.Count|Should -Be 1000;$result.Complete|Should -BeFalse
                $result.Warnings|Should -Contain 'Inventory.JobListingLimit'
                $script:calls.Clear()
                $ids=@(1..101|ForEach-Object{'{0:x8}-0000-0000-0000-000000000000' -f $_})
                {Get-VbrInventory -JobId $ids}|Should -Throw 'VBR.InventoryScopeLimit'
                $script:calls.Count|Should -Be 0
            }
        }
        It 'rejects nested use and exposes only explicit non-secret bound callbacks' {
            & $module {
                $script:VbrScope=@{Id='fixture'};{Get-VbrInventory}|Should -Throw 'VBR.InventoryUnavailableDuringAssessment'
                $script:VbrScope=$null;$script:VbrInventoryActive=$true
                {Get-VbrInventory}|Should -Throw 'VBR.InventoryInProgress'
                {Invoke-VbrScopedAssessment}|Should -Throw 'VBR.InventoryInProgress'
                ($script:state.Inventory.ToString())|Should -Not -Match 'SENTINEL|AccessToken|HttpClient'
                $script:calls.Count|Should -Be 0
            }
        }
    }
}
