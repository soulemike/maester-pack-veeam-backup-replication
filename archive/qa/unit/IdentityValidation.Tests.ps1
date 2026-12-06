function Invoke-VbrIdentityValidationTests {
Describe 'Guest identity validation contracts (offline, function AST only)' {
    BeforeAll {
        $script:guestSource=[IO.Path]::GetFullPath("$PSScriptRoot/../../lab/guest/Invoke-VbrIdentityValidation.ps1")
        $tokens=$null; $errors=$null
        $script:guestAst=[Management.Automation.Language.Parser]::ParseFile($guestSource,[ref]$tokens,[ref]$errors)
        if ($errors.Count) { throw 'Synthetic test fixture: guest source did not parse' }
        $script:guestFunctions=@{}
        foreach ($statement in $guestAst.EndBlock.Statements) {
            if ($statement -is [Management.Automation.Language.FunctionDefinitionAst]) {
                $script:guestFunctions[$statement.Name]=$statement
            }
        }
        $script:selected=@('Stop-Identity','Small','Property','StringProperty','GuidProperty','Allowed',
            'Read-Response','Http','Page-Items','Inspect-Owned','Scan-Outputs','Probe-AppInterop','Quarantine-SecretOutput','Require-ValidationBudget')
        foreach ($name in $selected) { if (-not $guestFunctions.ContainsKey($name)) { throw "Missing guest fixture function: $name" } }
        $script:sourceText=($selected | ForEach-Object { $guestFunctions[$_].Extent.Text }) -join "`n"
        # Extract the actual config-policy branch, not LoggingGate's registry, user-config or host checks.
        $logging=$guestFunctions['LoggingGate']
        if (-not $logging) { throw 'Missing guest logging fixture' }
        $branches=@($logging.Body.FindAll({ param($node)
            $node -is [Management.Automation.Language.IfStatementAst] -and
            $node.Extent.Text.StartsWith('if([IO.File]::Exists($config))',[StringComparison]::Ordinal)
        },$false))
        if ($branches.Count -ne 1) { throw 'Guest logging fixture changed' }
        $script:configBranch=$branches[0].Extent.Text
        if (-not ('VbrAuthMockHttpHandler' -as [type])) { Add-Type -Path "$PSScriptRoot/../AuthMockHttp.cs" }
    }
    BeforeEach {
        $source=$script:sourceText
        $config=$script:configBranch
        $script:guestModule=New-Module -Name VbrOfflineGuestIdentity -ScriptBlock {
            param($functions,$configBranch)
            . ([scriptblock]::Create($functions))
            . ([scriptblock]::Create('function Test-SyntheticPolicyConfig { param([string]$FixturePath) $config=$FixturePath; '+$configBranch+' }'))
            $script:origin=[uri]'https://vbr.example.invalid:9419/'
            $script:handler=[VbrAuthMockHttpHandler]::new()
            $script:client=[Net.Http.HttpClient]::new($script:handler,$true)
            $script:accessToken='SYNTHETIC_ADMIN_ACCESS'
            $script:tokenExpires=[DateTimeOffset]::UtcNow.AddHours(1)
            $script:journal=[ordered]@{
                id='11111111-1111-1111-1111-111111111111';clientId='client id:/é+%'
                name='maester-auth-0123456789abcdef-01234567';roleId='22222222-2222-2222-2222-222222222222'
            }
            $script:appSecret=$null; $script:AssessmentCredential=$null
            $script:validationClock=[Diagnostics.Stopwatch]::StartNew()
            Export-ModuleMember -Function @() -Variable @() -Alias @()
        } -ArgumentList $source,$config
    }
    AfterEach {
        try {
            & $guestModule {
                if ($script:client) { $script:client.Dispose(); $script:client=$null }
                if ($script:appSecret) { $script:appSecret.Dispose(); $script:appSecret=$null }
                if ($script:AssessmentCredential) { $script:AssessmentCredential.Password.Dispose(); $script:AssessmentCredential=$null }
            }
        } finally { if($guestModule){Remove-Module $guestModule -ErrorAction SilentlyContinue} }
    }

    It 'loads functions only, without executing the guest final exit or any task operation' {
        $guestAst.EndBlock.Statements.Count | Should -BeGreaterThan $selected.Count
        & $guestModule { (Allowed '/api/v1/serverInfo' 'GET') } | Should -BeTrue
        & $guestModule { $script:handler.Requests.Count } | Should -Be 0
    }

    It 'keeps a returned HTTP JSON document usable after temporary response bytes are cleared' {
        & $guestModule {
            $script:handler.Enqueue(200,'{"buildVersion":"13.2.0.193","vbrId":"11111111-1111-1111-1111-111111111111"}')
            $doc=Http '/api/v1/serverInfo' 'GET'
            try {
                (StringProperty $doc.RootElement 'buildVersion') | Should -Be '13.2.0.193'
                (GuidProperty $doc.RootElement 'vbrId') | Should -Be '11111111-1111-1111-1111-111111111111'
                $script:handler.Requests.Count | Should -Be 1
                $script:handler.Requests[0].Method | Should -Be 'GET'
                $script:handler.Requests[0].ApiVersion | Should -Be '1.3-rev3'
            } finally { $doc.Dispose() }
        }
    }

    It 'permits only scoped GETs, token/logout POSTs and owned-app write routes, rejecting other HTTP before sending' {
        & $guestModule {
            $id=$script:journal.id
            foreach ($entry in @(
                @('/api/v1/serverInfo','GET'),@('/api/v1/security/roles?skip=0&limit=100','GET'),
                @('/api/v1/security/roles?skip=9999&limit=100','GET'),
                @('/api/v1/security/applications?nameFilter=maester-auth-0123456789abcdef-01234567','GET'),
                @(('/api/v1/security/applications/'+$id),'GET'),@('/api/v1/security/applications','POST'),
                @(('/api/v1/security/applications/'+$id+'/secrets'),'POST'),
                @(('/api/v1/security/applications/'+$id),'DELETE'),
                @('/api/oauth2/token','POST'),@('/api/oauth2/logout','POST')
            )) { (Allowed $entry[0] $entry[1]) | Should -BeTrue }
            foreach ($entry in @(
                @('/api/v1/security/users','GET'),@('/api/v1/security/roles?skip=10000&limit=100','GET'),
                @('/api/v1/security/roles?skip=0&limit=101','GET'),@('/api/v1/security/applications','DELETE'),
                @(('/api/v1/security/applications/'+$id+'/secrets'),'DELETE'),
                @(('/api/v1/security/applications/'+$id+'/secrets'),'GET'),
                @('/api/v1/security/applications/../applications','DELETE'),
                @('/api/v1/security/applications?nameFilter=other','GET'),
                @('/api/oauth2/token','GET'),@('/api/v1/jobs','POST'),@('/api/v1/serverInfo','PATCH')
            )) {
                (Allowed $entry[0] $entry[1]) | Should -BeFalse
                { Http $entry[0] $entry[1] } | Should -Throw 'Lab.IdentityValidation.RouteScope'
            }
            $script:handler.Requests.Count | Should -Be 0
        }
    }

    It 'checks owned GUID, client ID, name, and the sole Backup Viewer role exactly' {
        & $guestModule {
            $valid=@{id=$script:journal.id;clientId=$script:journal.clientId;name=$script:journal.name
                roles=@(@{id=$script:journal.roleId;name='Backup Viewer'})}
            $doc=[Text.Json.JsonDocument]::Parse((ConvertTo-Json -InputObject $valid -Depth 6 -Compress))
            try { { Inspect-Owned $doc } | Should -Not -Throw } finally { $doc.Dispose() }
            foreach ($change in @('id','clientId','name','roleId','roleName','extraRole')) {
                $row=@{id=$valid.id;clientId=$valid.clientId;name=$valid.name
                    roles=@(@{id=$script:journal.roleId;name='Backup Viewer'})}
                switch ($change) {
                    id { $row.id='33333333-3333-3333-3333-333333333333' }
                    clientId { $row.clientId=$row.clientId.ToUpperInvariant() }
                    name { $row.name=$row.name.ToUpperInvariant() }
                    roleId { $row.roles[0].id='33333333-3333-3333-3333-333333333333' }
                    roleName { $row.roles[0].name='backup viewer' }
                    extraRole { $row.roles+=@{id=$script:journal.roleId;name='Backup Viewer'} }
                }
                $doc=[Text.Json.JsonDocument]::Parse((ConvertTo-Json -InputObject $row -Depth 6 -Compress))
                try { { Inspect-Owned $doc } | Should -Throw 'Lab.IdentityValidation.OwnershipAmbiguous' }
                finally { $doc.Dispose() }
            }
        }
    }

    It 'enforces bounded and stable page totals, counts and forward progress' {
        & $guestModule {
            $total=-1
            $first=[Text.Json.JsonDocument]::Parse('{"pagination":{"total":2,"count":1},"data":[{}]}')
            try { (Page-Items $first ([ref]$total) 0).GetArrayLength() | Should -Be 1 }
            finally { $first.Dispose() }
            $total | Should -Be 2
            foreach ($case in @(
                @('{"pagination":{"total":3,"count":1},"data":[{}]}',1),
                @('{"pagination":{"total":1001,"count":1},"data":[{}]}',0),
                @('{"pagination":{"total":2,"count":0},"data":[]}',1),
                @('{"pagination":{"total":2,"count":2},"data":[{},{}]}',1),
                @('{"pagination":{"total":2,"count":2},"data":[{}]}',0)
            )) {
                $page=[Text.Json.JsonDocument]::Parse($case[0])
                try { { Page-Items $page ([ref]$total) $case[1] } | Should -Throw 'Lab.IdentityValidation.PaginationChanged' }
                finally { $page.Dispose() }
            }
            $total=101
            $items=[object[]]::new(101); for ($i=0;$i -lt 101;$i++) { $items[$i]=@{} }
            $page=[Text.Json.JsonDocument]::Parse((ConvertTo-Json -InputObject @{pagination=@{total=101;count=101};data=$items} -Depth 4 -Compress))
            try { { Page-Items $page ([ref]$total) 0 } | Should -Throw 'Lab.IdentityValidation.PaginationChanged' }
            finally { $page.Dispose() }
        }
    }

    It 'rejects malformed config policy and wrong-typed or enabled logging flags using only synthetic files' {
        & $guestModule { param($folder)
            foreach ($case in @(
                @('{','Exception'),@('{"PowerShellPolicies":[]}','LoggingUnknown'),
                @('{"PowerShellPolicies":{"ModuleLogging":{"EnableModuleLogging":"false"}}}','LoggingUnknown'),
                @('{"PowerShellPolicies":{"ScriptBlockLogging":{"EnableScriptBlockLogging":0}}}','LoggingUnknown'),
                @('{"PowerShellPolicies":{"Transcription":{"EnableTranscripting":true}}}','LoggingEnabled'),
                @('{"PowerShellPolicies":{"OtherPolicy":{}}}','LoggingUnknown')
            )) {
                $path=Join-Path $folder 'synthetic-policy.json'
                [IO.File]::WriteAllText($path,$case[0])
                if ($case[1] -eq 'Exception') { { Test-SyntheticPolicyConfig $path } | Should -Throw }
                else { { Test-SyntheticPolicyConfig $path } | Should -Throw ('Lab.IdentityValidation.'+$case[1]) }
            }
            [IO.File]::WriteAllText((Join-Path $folder 'synthetic-policy.json'),'{"PowerShellPolicies":{"ModuleLogging":{"EnableModuleLogging":false}}}')
            { Test-SyntheticPolicyConfig (Join-Path $folder 'synthetic-policy.json') } | Should -Not -Throw
        } $TestDrive
    }

    It 'finds synthetic raw, HTML, URL, Base64 and Basic-encoded secrets without passing plaintext to scanner parameters' {
        & $guestModule { param($folder)
            $script:AssessmentCredential=[pscredential]::new('synthetic-admin',
                (ConvertTo-SecureString 'SYNTHETIC-admin:/雪+%42' -AsPlainText -Force))
            $script:appSecret=ConvertTo-SecureString 'SYNTHETIC-app:/é+%42' -AsPlainText -Force
            $safe=Join-Path $folder 'synthetic-report.json'
            [IO.File]::WriteAllText($safe,'{"result":"synthetic public evidence"}')
            (Scan-Outputs @($safe)) | Should -BeTrue
            $text='SYNTHETIC-app:/é+%42'
            $user=$script:journal.clientId
            foreach ($variant in @(
                $text,[Net.WebUtility]::HtmlEncode($text),[uri]::EscapeDataString($text),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($text)),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($user+':'+$text)),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes([Net.WebUtility]::UrlEncode($user)+':'+[Net.WebUtility]::UrlEncode($text))),
                [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('synthetic-admin:SYNTHETIC-admin:/雪+%42'))
            )) {
                [IO.File]::WriteAllText($safe,'{"result":"'+$variant+'"}')
                { Scan-Outputs @($safe) } | Should -Throw 'Lab.IdentityValidation.SecretInReport'
            }
            [IO.File]::WriteAllText($safe,'{"result":"synthetic public evidence"}')
            $html=Join-Path $folder 'synthetic-report.html'
            [IO.File]::WriteAllText($html,'<script id="maester-report-data">'+[Net.WebUtility]::HtmlEncode($text)+'</script>')
            { Scan-Outputs @($html) } | Should -Throw 'Lab.IdentityValidation.SecretInReport'
        } $TestDrive
    }

    It 'uses URL-encoded Basic credentials, only client_credentials, and a rev2 bearer jobs GET' {
        & $guestModule {
            $script:appSecret=ConvertTo-SecureString 'SYNTHETIC-app:/é+%42' -AsPlainText -Force
            $script:handler.Enqueue(200,'{"access_token":"SYNTHETIC_APP_ACCESS","expires_in":900}')
            $script:handler.Enqueue(200,'{"data":[]}')
            $script:handler.Enqueue(204,'')
            $result=Probe-AppInterop
            $result.appTokenHasRefresh | Should -BeFalse
            $result.rev2JobsGetStatus | Should -Be 200
            $script:handler.Requests.Count | Should -Be 3
            $post=$script:handler.Requests[0]; $get=$script:handler.Requests[1]
            $post.Method | Should -Be 'POST'; $post.Path | Should -Be '/api/oauth2/token'
            $post.ApiVersion | Should -Be '1.3-rev3'; $post.AuthorizationScheme | Should -Be 'Basic'
            $post.AuthorizationParameter | Should -Be ([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(
                [Net.WebUtility]::UrlEncode($script:journal.clientId)+':'+[Net.WebUtility]::UrlEncode('SYNTHETIC-app:/é+%42'))))
            $post.Body | Should -Be 'grant_type=client_credentials'
            $post.Body | Should -Not -Match 'refresh|password|username|secret'
            $get.Method | Should -Be 'GET'; $get.Path | Should -Be '/api/v1/jobs?skip=0&limit=1'
            $get.ApiVersion | Should -Be '1.3-rev2'; $get.AuthorizationScheme | Should -Be 'Bearer'
            $get.AuthorizationParameter | Should -Be 'SYNTHETIC_APP_ACCESS'
            $get.Body | Should -BeNullOrEmpty
            $script:handler.Requests[2].Path|Should -Be '/api/oauth2/logout'
            $script:handler.Requests[2].AuthorizationScheme|Should -Be 'Bearer'
        }
    }

    It 'rejects a returned application refresh token before requesting jobs' {
        & $guestModule {
            $script:appSecret=ConvertTo-SecureString 'SYNTHETIC-app:/é+%42' -AsPlainText -Force
            $script:handler.Enqueue(200,'{"access_token":"SYNTHETIC_APP_ACCESS","refresh_token":"SYNTHETIC_REFRESH"}')
            $script:handler.Enqueue(204,'')
            { Probe-AppInterop } | Should -Throw 'Lab.IdentityValidation.ApplicationRefreshTokenUnexpected'
            $script:handler.Requests.Count | Should -Be 2
            $script:handler.Requests[0].Body | Should -Be 'grant_type=client_credentials'
        }
    }
    It 'blocks application creation without enough elapsed-time budget for reports and cleanup' {
        & $guestModule {
            $script:validationClock=[pscustomobject]@{Elapsed=[timespan]::FromMinutes(21)}
            {Require-ValidationBudget 1800}|Should -Throw 'Lab.IdentityValidation.TimeBudget'
            $script:validationClock=[pscustomobject]@{Elapsed=[timespan]::FromMinutes(41)}
            {Require-ValidationBudget 600}|Should -Throw 'Lab.IdentityValidation.TimeBudget'
        }
    }
    It 'detects secrets inside compressed HTML data and quarantines the task-owned report' {
        & $guestModule {param($folder)
            $script:TaskFolder=$folder
            $script:AssessmentCredential=[pscredential]::new('synthetic-admin',(ConvertTo-SecureString 'SYNTHETIC_ADMIN_PASSWORD' -AsPlainText -Force))
            $script:appSecret=ConvertTo-SecureString 'SYNTHETIC_APP_PASSWORD' -AsPlainText -Force
            $memory=[IO.MemoryStream]::new();$gzip=[IO.Compression.GZipStream]::new($memory,[IO.Compression.CompressionLevel]::Optimal,$true)
            try{$bytes=[Text.Encoding]::UTF8.GetBytes('{"hidden":"SYNTHETIC_APP_PASSWORD"}');$gzip.Write($bytes,0,$bytes.Length)}finally{$gzip.Dispose()}
            try{$encoded=[Convert]::ToBase64String($memory.ToArray())}finally{$memory.Dispose()}
            $path=Join-Path $folder 'compressed-report.html'
            [IO.File]::WriteAllText($path,('<script id="maester-report-data" data-encoding="gzip+base64">'+$encoded+'</script>'))
            {Scan-Outputs @($path)}|Should -Throw 'Lab.IdentityValidation.SecretInReport'
            [IO.File]::Exists($path)|Should -BeFalse
            @(Get-ChildItem (Join-Path $folder 'quarantine-private') -File).Count|Should -Be 1
        } $TestDrive
    }
}
}
