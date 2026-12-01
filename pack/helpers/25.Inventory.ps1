function ConvertTo-VbrInventoryText {
    param($Value)
    if($Value -isnot [string] -or $Value.Length -gt 256 -or $Value -match '[\p{Cc}\p{Cf}]'){return $null}
    return $Value.Trim()
}

function Get-VbrInventoryData {
    [CmdletBinding()]
    param([string[]]$JobId)
    if(-not $script:VbrSession){throw 'VBR.NotConnected'}
    if($script:VbrScope){throw 'VBR.InventoryUnavailableDuringAssessment'}
    if($script:VbrInventoryActive){throw 'VBR.InventoryInProgress'}
    $selected=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $requested=$PSBoundParameters.ContainsKey('JobId')
    if($requested){
        if(-not $JobId){throw 'VBR.InventoryScopeRequired'}
        foreach($id in $JobId){
            if(-not(Test-VbrGuid $id)){throw 'VBR.InvalidInventoryScope'}
            $null=$selected.Add(([guid]$id).ToString('D'))
            if($selected.Count -gt 100){throw 'VBR.InventoryScopeLimit'}
        }
    }
    $script:VbrInventoryActive=$true
    try{
        $warnings=[collections.generic.List[string]]::new()
        $jobs=[collections.generic.List[object]]::new();$repos=[collections.generic.List[object]]::new()
        $knownJobs=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        $jobData=Get-VbrAssessmentEvidence 'GetAllJobs'
        foreach($record in @($jobData.Data)){
            $id=Get-VbrField $record @('id')
            if(-not(Test-VbrGuid $id) -or -not $knownJobs.Add(([guid]$id).ToString('D'))){throw 'VBR.InventoryInvalidResponse'}
            if($jobs.Count -lt 1000){$jobs.Add([pscustomobject]@{Id=([guid]$id).ToString('D');Name=(ConvertTo-VbrInventoryText (Get-VbrField $record @('name')));Type=(ConvertTo-VbrInventoryText (Get-VbrField $record @('type')))})}
        }
        if(@($jobData.Data).Count -gt 1000){$warnings.Add('Inventory.JobListingLimit')}
        foreach($id in $selected){if(-not $knownJobs.Contains($id)){throw 'VBR.InventoryJobNotVisible'}}
        $jobData=$null
        $repoData=Get-VbrAssessmentEvidence 'GetAllRepositories'
        foreach($record in @($repoData.Data)|Select-Object -First 1000){
            $id=Get-VbrField $record @('id');if(-not(Test-VbrGuid $id)){throw 'VBR.InventoryInvalidResponse'}
            $repos.Add([pscustomobject]@{Id=([guid]$id).ToString('D');Name=(ConvertTo-VbrInventoryText (Get-VbrField $record @('name')))})
        }
        if(@($repoData.Data).Count -gt 1000){$warnings.Add('Inventory.RepositoryListingLimit')}
        $repoData=$null
        $objects=@{};$calls=0
        if($requested){
            $backupData=Get-VbrAssessmentEvidence 'GetAllBackups'
            $backups=@($backupData.Data|Where-Object{(Get-VbrField $_ @('jobId')) -in $selected}|Sort-Object {Get-VbrField $_ @('id')})
            foreach($id in $selected){if(-not @($backups|Where-Object{(Get-VbrField $_ @('jobId')) -eq $id}).Count){$warnings.Add('Inventory.SelectedJobHasNoBackup')}}
            if($backups.Count -gt 32){$warnings.Add('Inventory.BackupLookupLimit')}
            foreach($backup in @($backups|Select-Object -First 32)){
                $id=Get-VbrField $backup @('id');$job=Get-VbrField $backup @('jobId')
                if(-not(Test-VbrGuid $id)){$warnings.Add('Inventory.InvalidBackup');continue}
                $calls++
                try{
                    $data=Get-VbrAssessmentEvidence 'GetBackupObjects' @{id=$id}
                    $seenObjects=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
                    foreach($record in @($data.Data)){
                        $objectId=Get-VbrField $record @('id')
                        if(-not(Test-VbrGuid $objectId)){throw 'VBR.InventoryInvalidResponse'}
                        $objectId=([guid]$objectId).ToString('D')
                        if(-not $seenObjects.Add($objectId)){throw 'VBR.InventoryInvalidResponse'}
                        $name=ConvertTo-VbrInventoryText (Get-VbrField $record @('name'))
                        if(-not $objects.ContainsKey($objectId)){
                            if($objects.Count -ge 100){$warnings.Add('Inventory.ProtectedObjectLimit');break}
                            $objects[$objectId]=[pscustomobject]@{Id=$objectId;Name=$name;JobIds=[collections.generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);NameAmbiguous=$false}
                        }
                        $item=$objects[$objectId];$null=$item.JobIds.Add(([guid]$job).ToString('D'))
                        if($name -and $item.Name -and $name -cne $item.Name){$item.Name=$null;$item.NameAmbiguous=$true}
                        elseif(-not $item.NameAmbiguous -and -not $item.Name){$item.Name=$name}
                    }
                }catch{
                    $code=$_.Exception.Message
                    if($code -match '^VBR\.(?:NotConnected|PermissionDenied|TransportFailure.*|AuthenticationFailed|InvalidAuthenticationResponse|InvalidJson|RenewalFailed|RetryDeadlineExceeded.*|ConcurrentRequestUnsupported|RequestFailed|UnsafeOrigin|InvalidParameter|Unregistered\w+|AdminProfileRequired|HttpStatus\.(?:401|403|408|429|5\d\d))$'){throw}
                    $warnings.Add('Inventory.BackupObjectsIncomplete')
                }
                if($warnings.Contains('Inventory.ProtectedObjectLimit')){break}
            }
        }
        if($requested -and $objects.Count -eq 0){$warnings.Add('Inventory.NoProtectedObjectCandidates')}
        $projected=@($objects.Values|Sort-Object Id|ForEach-Object{[pscustomobject]@{Id=$_.Id;Name=$_.Name;JobIds=@($_.JobIds|Sort-Object)}})
        [pscustomobject]@{Jobs=$jobs.ToArray();Repositories=$repos.ToArray();ProtectedObjects=$projected;ProtectedObjectsRequested=$requested;Complete=($warnings.Count -eq 0);Warnings=@($warnings.ToArray()|Select-Object -Unique);BackupLookups=$calls}
    }finally{$script:VbrInventoryActive=$false}
}
