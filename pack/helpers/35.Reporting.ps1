function Get-VbrControlPolicyText {
    param([string]$Control, [hashtable]$Policy)
    switch ($Control) {
        '1001' { "Build at least **$($Policy.MinimumVersion)** and the supported family minimum: VBR 13.1 **13.1.2.57** or VBR 13.2 **13.2.0.193**. Unknown product families require qualification." }
        '1002' { 'Every expected repository is **online** and **not out of date**.' }
        '1003' { "Veeam-reported Security Analyzer last run completed successfully within **$($Policy.MaximumSecurityAnalyzerAgeHours) hours**; this is run health only, not findings or OS validation. Warning handling: **$($Policy.WarningHandling)**." }
        '2001' { 'Configuration backup is **enabled**.' }
        '2002' { "Keep at least **$($Policy.MinimumConfigurationBackupRestorePoints) configuration-backup restore points**." }
        '2003' {
            $days = if (Test-VbrRequiredScheduleDays $Policy.RequiredConfigurationBackupDays) { @($Policy.RequiredConfigurationBackupDays) -join ', ' } else { 'invalid weekday policy' }
            "Configuration backup scheduling is enabled and covers **$days**."
        }
        '2010' { "Use day-based retention of at least **$($Policy.MinimumRetentionDays) days**. Upgrade restore-point-based jobs to day-based retention; counts are not converted to days." }
        '2011' { 'Upgrade any restore-point-based jobs to day-based retention, regardless of configured point count. Skip only when every assessed job has a verified day-based mode; minimum days are assessed by 2010.' }
        '2012' {
            $days = if (Test-VbrRequiredScheduleDays $Policy.RequiredJobBackupDays) { @($Policy.RequiredJobBackupDays) -join ', ' } else { 'invalid weekday policy' }
            "Expected jobs are enabled, run automatically, and their schedules cover **$days**."
        }
        '2013' { 'Backup health checks are **enabled**. Frequency and successful execution are not assessed.' }
        '2014' { 'For explicitly selected VMware and Hyper-V backup jobs, prefer **Tag** inclusion without explicit VM/template selectors. Opt in with generic **Tags**; the legacy VMware-only preference does not apply to Hyper-V. This is not resolved protection coverage.' }
        '2015' { 'Every expected job is assigned exactly once to one of at least **two distinct declared service classes** and meets its own day-based retention and required enabled automatic weekday schedule. Unconfigured class policy is Investigate.' }
        '2016' {
            $days = if (Test-VbrRequiredScheduleDays $Policy.RequiredJobBackupDays) { @($Policy.RequiredJobBackupDays) -join ', ' } else { 'invalid weekday policy' }
            "The explicitly designated catch-all job must be enabled, automatic, retain at least **$($Policy.MinimumRetentionDays) days**, and run on **$days**. This checks only configured job state, not protected-asset coverage."
        }
        '3001' { "Each expected protected object has a job-correlated restore point no older than **$($Policy.MaximumRestorePointAgeHours) hours**." }
        '3002' { "For every API-visible supported job verified as enabled (or explicitly selected enabled job), the latest backup finishes **Success** without cancellation. Disabled jobs are excluded; unknown enablement needs review. Warning handling: **$($Policy.WarningHandling)**." }
        '3003' { "No active backup session exceeds **$($Policy.MaximumRunningSessionHours) hours**. Completed sessions are not active." }
        '3004' { "Each expected repository is online/current with at least **$($Policy.MinimumFreeSpacePercent)%** and **$($Policy.MinimumFreeSpaceGB) API-reported GB** free; both limits must be met." }
        '3005' { "The last successful configuration backup is no older than **$($Policy.MaximumConfigurationBackupAgeHours) hours**." }
        '3006' { "Each expected protected object has at least **$($Policy.MinimumAvailableRestorePoints) listed restore points** in one clean correlated job history; jobs are not summed and usability is not verified." }
        '3007' { "Each expected protected object has a point on each of **$($Policy.RequiredRecoveryDays) complete UTC dates before today** in one clean job history. Zero means unconfigured; this is not an inferred retention/RPO requirement." }
        '4001' { 'Current configuration-backup encryption is **enabled**.' }
        '4010' { 'Current backup-job encryption is **enabled** for every expected job.' }
        '4011' { 'Informational review of each job''s application-aware setting and explicitly listed application classification. For known SQL Server or Active Directory workloads, verify whether application-aware processing is appropriate; it is not mandatory for every job.' }
        '4020' { 'Review all Veeam-reported Security Analyzer best-practice findings. No finding provides a run identity or timestamp proving association with lastRun; no clean or OS-validated verdict is inferred.' }
        '4030' { 'Review VBR users and groups, assigned roles, service-account flags and reported MFA. This advisory does not validate underlying account enablement or grant/revoke access.' }
        '4031' { 'Review registered VBR applications, ownership, roles and reported secret expiry. Inventory requires an authorized Backup Administrator and REST 1.3-rev3; no secret value is assessed or displayed.' }
        '4032' { 'Prefer application authentication for supported read-only automation. Administrator-only inventory requires a separate authorized user connection; review the actual connector-recorded method, endpoint, revision and TLS state.' }
        '4033' { 'Require a fresh authenticated TLS 1.3 connection to the configured HTTPS listener with observed approved ML-KEM or ML-KEM hybrid key exchange, a verified client offer, approved AEAD record protection and a validated ML-DSA/SLH-DSA certificate path. Missing, invalid, non-PQC or unverifiable evidence fails. Revocation follows environment policy and is not independently verified; other connections and classical fallback are not assessed.' }
    }
}

function Format-VbrReportValue {
    param($Value)
    # Only normalized, explicitly recognized values enter Markdown, never arbitrary API text.
    if ($null -eq $Value) { return '_Not available_' }
    if ($Value -is [bool]) { return $(if ($Value) { '**Yes**' } else { '**No**' }) }
    if ($Value -is [DateTimeOffset]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') + ' UTC' }
    $number = Get-VbrTypedNumber $Value
    if ($number.State -eq 'Supported') { return $number.Value.ToString('0.##', [cultureinfo]::InvariantCulture) }
    if (Test-VbrGuid $Value) { return '`' + $Value + '`' }
    if ($Value -is [string] -and $Value -cmatch '^\d+\.\d+\.\d+\.\d+$') { return $Value }
    if ($Value -cin @('Days','RestorePoints','Success','Failed','Warning','Unknown')) { return [string]$Value }
    return '_Unrecognized value_'
}

function Format-VbrObjectIdentifier {
    param([string]$Id, $JobNames)
    if (-not (Test-VbrGuid $Id)) { return '_Identifier not available_' }
    $name = if ($JobNames -is [collections.IDictionary] -and $JobNames.Contains($Id)) { $JobNames[$Id] } else { $null }
    if ($name -isnot [string] -or [string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 256 -or $name -match '[\p{Cc}\p{Cf}]') { return '`' + $Id + '`' }
    # Names are display-only. Escape HTML and Markdown so API names cannot create
    # links, images, table rows, headings or active markup in a private report.
    $escaped = [Net.WebUtility]::HtmlEncode($name.Trim())
    # Keep numeric HTML entities intact; escaping their # breaks Unicode names.
    $escaped = [regex]::Replace($escaped, '([\\`*_{}\[\]()+.!|~\-])', '\$1')
    return '**' + $escaped + '** (Object ID: `' + $Id + '`)'
}

function Get-VbrReaderAdministratorNotice {
    param([Parameter(Mandatory)]$Verdict)
    if ($Verdict.Status -cne 'Investigate' -or -not $script:VbrSession) { return $null }
    $unavailable = (Get-VbrField $Verdict @('AdministratorEvidenceUnavailable')) -eq $true
    $explicitReader = $script:VbrSession.Profile -ceq 'OperationalReader'
    if (-not $unavailable -and -not $explicitReader) { return $null }
    $control = Get-VbrField $Verdict @('Control')
    if ($control -isnot [string] -or $control -cnotmatch '^\d{4}$') { return $null }
    if ($null -eq $script:VbrAdministratorTestIds) {
        if (-not $script:VbrPackRoot) { Initialize-VbrCatalog }
        $permissions = ConvertFrom-VbrJson ([IO.File]::ReadAllText((Join-Path $script:VbrPackRoot 'catalog/permissions.json')))
        # Host placeholders have no resource operations and remain unconditional Skipped.
        $script:VbrAdministratorTestIds = @($permissions.Tests | Where-Object {
            $_.Profile -ceq 'ComprehensiveAdministrator' -and $_.Operations.Count -gt 0
        } | ForEach-Object { $_.TestId })
    }
    if ('MP.VBR.' + $control -cnotin $script:VbrAdministratorTestIds) { return $null }
    $explanation = if ($explicitReader) {
        'Administrator-only evidence collection was explicitly restricted for this run, so that evidence was not requested.'
    } else {
        'The API denied the administrator-only evidence read for this test (HTTP 403). Access to other endpoints may differ; identity inventory access does not establish every endpoint permission.'
    }
    return '> **⚠ Administrator permissions required — evidence unavailable**' + "`n>`n" +
        '> **Investigate:** ' + $explanation + ' To collect the results, reconnect without the reader restriction using an approved identity authorized for the required endpoint, then rerun the test. No profile or administrator opt-in is needed for automatic detection. The effective Veeam role is unverified. User/application identity inventory requires an authorized **Backup Administrator** user connection; applications cannot receive that built-in role.'
}

function ConvertTo-VbrVerdictMarkdown {
    param([Parameter(Mandatory)]$Verdict)
    $finding = ConvertTo-VbrReadableFinding -Verdict $Verdict
    $administratorNotice = Get-VbrReaderAdministratorNotice -Verdict $Verdict
    if ($administratorNotice) { $finding = $administratorNotice + "`n`n" + $finding }
    if ($script:VbrSession -and $script:VbrSession.TransportSecurity -in @('Plaintext','CertificateUnverified')) {
        $warning = Get-VbrTransportSecurityWarning $script:VbrSession.TransportSecurity
        if ($warning) { return '**Transport security warning:** ' + $warning + "`n`n" + $finding }
    }
    return $finding
}

function Set-VbrReportProductIcon {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)
    # Compatibility adapter verified against the pinned Maester 3.0.0 GA renderer,
    # whose product-image function matches the earlier rc83 template. No custom-icon
    # API. Only the product-image function changes; result data/metadata do not.
    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.LinkType -or $file.Extension -cne '.html' -or $file.Length -gt 16MB) { throw 'VBR.InvalidReportArtifact' }
    $html = [IO.File]::ReadAllText($file.FullName)
    # Match the complete original function, including its React builder and CSS
    # dependencies. A changed/minifier-renamed renderer is not patched.
    $marker = 'function di({product:e,size:t=``}){let[n,r]=I(!1);return e?oi[e]&&!n&&!ui.has(e)?B(`img`,{className:`mt-pm ${t}`,"data-product":e,src:`${ai}/products/${oi[e]}`,alt:``,"aria-hidden":`true`,referrerPolicy:`no-referrer`,onError:()=>{ui.add(e),r(!0)}}):B(`span`,{className:`mt-pm ${t}`,"aria-hidden":`true`,children:li[e]||e.slice(0,2)}):null}'
    if (($html.Split(@($marker), [StringSplitOptions]::None)).Count -ne 2) {
        Write-Warning 'VBR product icon was not applied: report renderer is not the supported pinned template. Assessment results are unchanged.'
        return
    }
    $asset = Join-Path $script:VbrPackRoot 'helpers/assets/veeam-backup-replication.svg'
    if ((Get-FileHash -LiteralPath $asset -Algorithm SHA256).Hash -ine '855c4c17b6ec460a302ef2b4312d23b5366f05c2a97cc6ccf51a5dcee765239a') { throw 'VBR.InvalidReportIcon' }
    $data = 'data:image/svg+xml;base64,' + [Convert]::ToBase64String([IO.File]::ReadAllBytes($asset))
    $replacement = $marker.Replace('return e?', 'return e==="Veeam Backup & Replication"?B("img",{className:`mt-pm ${t}`,"data-product":e,src:"' + $data + '",alt:"", "aria-hidden":"true"}):e?')
    $updated = $html.Replace($marker, $replacement)
    $temporary = $file.FullName + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($temporary, $updated, [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $temporary -Destination $file.FullName -Force -ErrorAction Stop
    } finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force } }
}

function Set-VbrReportAttachmentTheme {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $file = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($file.LinkType -or $file.Extension -cne '.html' -or $file.Length -gt 16MB) { throw 'VBR.InvalidReportArtifact' }
    $html = [IO.File]::ReadAllText($file.FullName)
    $themeFunction = 'function vbrInventoryTheme(e){return e?.TestId===`MP.VBR.0001`&&[`Environment Summary`,`Environment Topology`,`Architecture Workshop`].includes(e.Name)}'
    if ($html.Contains($themeFunction)) { return }

    # Maester 3.0.0 renders attachments in opaque sandboxed iframes. Inject only
    # a fixed color-scheme declaration into our pages, without changing the
    # sandbox, running child scripts, or touching compressed attachment data.
    $frame = 'async function vn(e,t){let n=await pn(e);t.setAttribute(`sandbox`,mn),t.srcdoc=_n(n)}'
    $view = 'function lh(){let{selectedTenant:e}=ni(),{pathname:t}=en(),n=un(e,t),r=R(null),[i,a]=I();return L(()=>{a(void 0),n&&r.current&&vn(n,r.current).catch(e=>a(e instanceof Error?e.message:String(e)))},[n?.Id])'
    $popup = 'function yn(e){let t=window.open(``,`_blank`);t&&(t.opener=null,t.document.title=e.Name,t.document.body.textContent=`Opening ${e.Name}…`,pn(e).then(n=>{let r=`<!doctype html><html><head><meta charset="utf-8"><title>${hn(e.Name)}</title><style>html,body,iframe{margin:0;width:100%;height:100%;border:0;display:block}</style></head><body><iframe sandbox="${mn}" srcdoc="${hn(_n(n))}"></iframe></body></html>`;t.location.replace(URL.createObjectURL(new Blob([r],{type:`text/html`})))},n=>{t.document.body.textContent=`${e.Name} could not be opened: ${n instanceof Error?n.message:String(n)}`}))}'
    foreach ($marker in @($frame, $view, $popup)) {
        $index = $html.IndexOf($marker, [StringComparison]::Ordinal)
        if ($index -lt 0 -or $index -ne $html.LastIndexOf($marker, [StringComparison]::Ordinal)) {
            Write-Warning 'VBR inventory theme was not applied: report renderer is not the supported pinned template.'
            return
        }
    }
    $frameThemed = $themeFunction + 'function vbrInventoryColor(e,t){return t==null?e:e.replace(`color-scheme:light dark`,`color-scheme:${t===`dark`?`dark`:`light`}`)}' +
        'async function vn(e,t,r){let n=await pn(e);t.setAttribute(`sandbox`,mn),t.srcdoc=_n(vbrInventoryColor(n,r))}'
    # Reload static attachments on theme changes. Keep the workshop document alive
    # so changing theme cannot destroy unsaved planning state. Send only the theme.
    $viewThemed = $view.Replace('[i,a]=I();', '[i,a]=I(),{resolvedTheme:s}=ma(),w=vbrInventoryTheme(n)&&n.Name===`Architecture Workshop`,o=vbrInventoryTheme(n)&&!w?s:null;L(()=>{let e=r.current;if(!w||!e)return;let t=()=>e.contentWindow?.postMessage({vbrWorkshopTheme:s},`*`);e.addEventListener(`load`,t);t();return()=>e.removeEventListener(`load`,t)},[n?.Id,s,w]);').Replace('vn(n,r.current)', 'vn(n,r.current,o)').Replace('[n?.Id]', '[n?.Id,o]')
    $popupThemed = $popup.Replace('let t=window.open', 'let s=vbrInventoryTheme(e)?(document.documentElement.classList.contains(`dark`)?`dark`:`light`):null,t=window.open').Replace('hn(_n(n))', 'hn(_n(vbrInventoryColor(n,s)))')
    $updated = $html.Replace($frame, $frameThemed).Replace($view, $viewThemed).Replace($popup, $popupThemed)
    $temporary = $file.FullName + '.' + [guid]::NewGuid().ToString('N') + '.tmp'
    try {
        [IO.File]::WriteAllText($temporary, $updated, [Text.UTF8Encoding]::new($false))
        Move-Item -LiteralPath $temporary -Destination $file.FullName -Force -ErrorAction Stop
    } finally { if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force } }
}
