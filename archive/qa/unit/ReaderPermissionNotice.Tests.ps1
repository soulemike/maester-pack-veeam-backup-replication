function Invoke-VbrReaderPermissionNoticeTests {
    Describe 'Reader-only administrator evidence notices' {
        BeforeAll {
            $script:readerNoticeRoot=[IO.Path]::GetFullPath("$PSScriptRoot/../../../pack")
            $script:readerNoticeModule=New-Module -Name VbrReaderNotice -ScriptBlock {
                param($root)
                foreach($file in Get-ChildItem (Join-Path $root 'helpers') -Filter '*.ps1' -File|Sort-Object Name){. $file.FullName}
                $script:VbrPackRoot=$root
                $script:VbrSession=@{Profile='OperationalReader';AccessMode='OperationalReader';AuthenticationMethod='Application';TransportSecurity='Verified'}
                Export-ModuleMember -Function @() -Variable @() -Alias @()
            } -ArgumentList $readerNoticeRoot
        }
        AfterAll {Remove-Module $readerNoticeModule -ErrorAction SilentlyContinue}
        It 'uses the permission catalog for every administrator-only API test' {
            & $readerNoticeModule {
                $catalog=ConvertFrom-VbrJson ([IO.File]::ReadAllText((Join-Path $script:VbrPackRoot 'catalog/permissions.json')))
                $required=@($catalog.Tests|Where-Object {$_.Profile -ceq 'ComprehensiveAdministrator' -and $_.Operations.Count -gt 0})
                $required.Count|Should -Be 10
                foreach($test in $required){
                    $verdict=[pscustomobject]@{Status='Investigate';Control=$test.TestId.Substring(7)}
                    $notice=Get-VbrReaderAdministratorNotice $verdict
                    $notice|Should -Match '^> \*\*⚠ Administrator permissions required'
                    $notice|Should -Match 'Administrator-only evidence collection was explicitly restricted for this run, so that evidence was not requested\.'
                    $notice|Should -Not -Match 'OperationalReader|ComprehensiveAdministrator|Unvalidated'
                    $notice|Should -Match 'approved identity authorized for the required endpoint.*No profile or administrator opt-in'
                }
            }
        }
        It 'places the notice above the original findings without changing their reason or verdict' {
            & $readerNoticeModule {
                $v=New-VbrVerdict Investigate 'Administrator profile is required; no request was sent.'
                $v|Add-Member Control '2001'
                $markdown=ConvertTo-VbrVerdictMarkdown $v
                $markdown.StartsWith('> **⚠ Administrator permissions required')|Should -BeTrue
                $markdown|Should -Match '### Configuration backup'
                $markdown|Should -Match 'no request was sent'
                $v.Status|Should -Be 'Investigate'
                $v.Reason|Should -Be 'Administrator profile is required; no request was sent.'
            }
        }
        It 'covers both password and application reader connections without asserting their underlying account roles' {
            & $readerNoticeModule {
                foreach($method in @('Password','Application')){
                    $script:VbrSession.AuthenticationMethod=$method
                    Get-VbrReaderAdministratorNotice ([pscustomobject]@{Status='Investigate';Control='4031'})|Should -Match 'Administrator-only evidence collection was explicitly restricted for this run, so that evidence was not requested\.'
                }
            }
        }
        It 'does not add notices to administrator runs, reader-capable tests, missing connections or host placeholders' {
            & $readerNoticeModule {
                $v=[pscustomobject]@{Status='Investigate';Control='2001'}
                $script:VbrSession.Profile='ComprehensiveAdministrator'
                $script:VbrSession.AccessMode='ComprehensiveAdministrator'
                Get-VbrReaderAdministratorNotice $v|Should -BeNullOrEmpty
                $script:VbrSession.Profile='OperationalReader'
                $script:VbrSession.AccessMode='OperationalReader'
                foreach($id in @('2010','4011','4032','5010','5016')){Get-VbrReaderAdministratorNotice ([pscustomobject]@{Status='Investigate';Control=$id})|Should -BeNullOrEmpty}
                foreach($status in @('Pass','Fail','Skipped')){Get-VbrReaderAdministratorNotice ([pscustomobject]@{Status=$status;Control='2001'})|Should -BeNullOrEmpty}
                $session=$script:VbrSession
                try{$script:VbrSession=$null;Get-VbrReaderAdministratorNotice $v|Should -BeNullOrEmpty}finally{$script:VbrSession=$session}
            }
        }
        It 'only shows Auto notices when this specific administrator endpoint was unavailable' {
            & $readerNoticeModule {
                $original=$script:VbrSession
                try {
                    $script:VbrSession=@{Profile='Auto';AccessMode='OperationalReader';AccessValidation='IdentityInventoryDenied';TransportSecurity='Verified'}
                    $advisory=[pscustomobject]@{Status='Investigate';Control='4030'}
                    Get-VbrReaderAdministratorNotice $advisory | Should -BeNullOrEmpty
                    $advisory|Add-Member AdministratorEvidenceUnavailable $true
                    Get-VbrReaderAdministratorNotice $advisory | Should -Match 'API denied.*HTTP 403'
                    $script:VbrSession.AccessMode='ComprehensiveAdministrator'
                    Get-VbrReaderAdministratorNotice $advisory | Should -Match 'API denied.*HTTP 403'
                } finally { $script:VbrSession=$original }
            }
        }
        It 'preserves the separate transport warning as well as the administrator notice' {
            & $readerNoticeModule {
                $script:VbrSession.TransportSecurity='CertificateUnverified'
                try{
                    $v=New-VbrVerdict Investigate 'Administrator profile is required; no request was sent.'
                    $v|Add-Member Control '4030'
                    $markdown=ConvertTo-VbrVerdictMarkdown $v
                    $markdown|Should -Match '^\*\*Transport security warning:'
                    $markdown|Should -Match 'Administrator permissions required'
                }finally{$script:VbrSession.TransportSecurity='Verified'}
            }
        }
    }
}
