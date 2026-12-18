<#
.SYNOPSIS
    Checks App Service web apps and function apps for HTTPS-only, minimum TLS, FTP, remote debugging
    and language runtimes that are out of support.

.DESCRIPTION
    Read-only. Lists apps with Get-AzWebApp, then reads each app's configuration (the list call does
    not return SiteConfig). Deployment slots are not checked.

    Verdicts:
      OK        no findings
      WARN      plain FTP allowed, remote debugging on, public network access with no access
                restriction, or a runtime that reaches end of support within -WarnDays
      CRITICAL  HTTP allowed (HTTPS-only off), minimum TLS below 1.2, or a runtime past end of support
      UNKNOWN   the app's configuration could not be read

.PARAMETER WarnDays
    Warn when a runtime reaches end of support within this many days. Default 180.

.PARAMETER EndOfLife
    Extra or corrected end-of-support dates, as a hashtable of 'STACK|version' = 'yyyy-MM-dd', for
    example @{ 'NODE|24' = '2028-04-30' }. These override the built-in table.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzAppServiceSecurity.ps1 | Where-Object Status -ne 'OK' | Format-Table App, Runtime, Findings, Status

.EXAMPLE
    .\Get-AzAppServiceSecurity.ps1 -EndOfLife @{ 'PYTHON|3.11' = '2027-10-31' } -HtmlReport .\appservice.html

.NOTES
    Minimum role: Reader on the subscription. App settings and connection strings are not read.
    Modules: Az.Accounts, Az.Websites. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: PSSite (Name, ResourceGroup, Kind, HttpsOnly, PublicNetworkAccess) and SiteConfig
    (MinTlsVersion, FtpsState, RemoteDebuggingEnabled, LinuxFxVersion, NetFrameworkVersion,
    PhpVersion, PythonVersion, NodeVersion, IpSecurityRestrictions) checked against the installed
    module. NOT verified on Microsoft Learn: the end-of-support table. App Service follows each
    language community's end-of-life dates; the built-in dates are those community dates as known in
    December 2026. Check them against the App Service language support policy and pass -EndOfLife
    for anything newer. Windows Node.js apps set their version in an app setting, which is not read,
    so their runtime shows as unknown.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3650)]
    [int]$WarnDays = 180,
    [hashtable]$EndOfLife = @{},
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Export-Report {
    # Optional CSV and HTML copies of the result. Values are HTML-encoded by ConvertTo-Html.
    param([object[]]$Rows, [string]$Title, [string]$Csv, [string]$Html)
    if ($Csv) { $Rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding utf8 }
    if ($Html) {
        $head = '<title>{0}</title><style>body{{font-family:Segoe UI,Arial,sans-serif;font-size:13px}}table{{border-collapse:collapse}}th,td{{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}}th{{background:#f3f3f3}}</style>' -f [System.Net.WebUtility]::HtmlEncode($Title)
        $intro = '<h1>{0}</h1><p>Read-only report generated {1} UTC.</p>' -f [System.Net.WebUtility]::HtmlEncode($Title), (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')
        $document = ($Rows | ConvertTo-Html -Head $head -PreContent $intro | Out-String) -replace '<td>CRITICAL</td>', '<td style="background:#f8d7da">CRITICAL</td>' -replace '<td>WARN</td>', '<td style="background:#fff3cd">WARN</td>' -replace '<td>UNKNOWN</td>', '<td style="background:#e2e3e5">UNKNOWN</td>'
        $document | Out-File -LiteralPath $Html -Encoding utf8
    }
}

# Community end-of-life dates (not confirmed on Microsoft Learn; see NOTES).
$support = @{
    'NODE|14' = '2023-04-30'; 'NODE|16' = '2023-09-11'; 'NODE|18' = '2025-04-30'; 'NODE|20' = '2026-04-30'; 'NODE|22' = '2027-04-30'
    'PYTHON|3.7' = '2023-06-27'; 'PYTHON|3.8' = '2024-10-07'; 'PYTHON|3.9' = '2025-10-31'; 'PYTHON|3.10' = '2026-10-31'; 'PYTHON|3.11' = '2027-10-31'; 'PYTHON|3.12' = '2028-10-31'
    'PHP|7.4' = '2022-11-28'; 'PHP|8.0' = '2023-11-26'; 'PHP|8.1' = '2025-12-31'; 'PHP|8.2' = '2026-12-31'; 'PHP|8.3' = '2027-12-31'
    'DOTNET|3.1' = '2022-12-13'; 'DOTNET|5.0' = '2022-05-10'; 'DOTNET|6.0' = '2024-11-12'; 'DOTNET|7.0' = '2024-05-14'; 'DOTNET|8.0' = '2026-11-10'; 'DOTNET|9.0' = '2026-11-10'
}
foreach ($k in $EndOfLife.Keys) { $support[$k.ToUpperInvariant()] = $EndOfLife[$k] }

function Get-Runtime {
    # Returns 'STACK|version' normalised to the keys of the support table, or ''.
    param($Config)
    $stack = ''; $version = ''
    if ($Config.LinuxFxVersion -and $Config.LinuxFxVersion -match '^([A-Za-z]+)\|(.+)$') {
        $stack = $Matches[1].ToUpperInvariant(); $version = $Matches[2]
    } elseif ($Config.PhpVersion) { $stack = 'PHP'; $version = $Config.PhpVersion }
    elseif ($Config.PythonVersion) { $stack = 'PYTHON'; $version = $Config.PythonVersion }
    elseif ($Config.NodeVersion) { $stack = 'NODE'; $version = $Config.NodeVersion }
    elseif ($Config.NetFrameworkVersion -match '^v(\d+)\.') { if ([int]$Matches[1] -ge 5) { $stack = 'DOTNET'; $version = $Config.NetFrameworkVersion.TrimStart('v') } }
    if (-not $stack) { return '' }
    if ($stack -eq 'DOTNETCORE') { $stack = 'DOTNET' }
    $version = $version.TrimStart('~')
    switch ($stack) {
        'NODE' { if ($version -match '^(\d+)') { $version = $Matches[1] } }
        'DOTNET' { if ($version -match '^(\d+)(\.(\d+))?') { $version = '{0}.{1}' -f $Matches[1], $(if ($Matches[3]) { $Matches[3] } else { '0' }) } }
        default { if ($version -match '^(\d+\.\d+)') { $version = $Matches[1] } }
    }
    return "$stack|$version"
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$today = (Get-Date).Date
$rows = foreach ($listed in @(Get-AzWebApp)) {
    try {
        $app = Get-AzWebApp -ResourceGroupName $listed.ResourceGroup -Name $listed.Name
        $config = $app.SiteConfig
        if (-not $config) { throw 'SiteConfig was not returned.' }
    } catch {
        [pscustomobject]@{ App = $listed.Name; ResourceGroup = $listed.ResourceGroup; Kind = $listed.Kind; Runtime = ''; EndOfSupport = ''; Findings = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check Reader access to the app.' }
        continue
    }
    $critical = [System.Collections.Generic.List[string]]::new()
    $warn = [System.Collections.Generic.List[string]]::new()
    $fixes = [System.Collections.Generic.List[string]]::new()

    if (-not $app.HttpsOnly) { $critical.Add('HTTPS-only off'); $fixes.Add('Turn on HTTPS Only (Configuration > General settings).') }
    if ($config.MinTlsVersion -and $config.MinTlsVersion -notin '1.2', '1.3') { $critical.Add("minimum TLS $($config.MinTlsVersion)"); $fixes.Add('Set minimum inbound TLS to 1.2.') }
    if ($config.FtpsState -eq 'AllAllowed') { $warn.Add('plain FTP allowed'); $fixes.Add('Set FTP state to "FTPS only" or "Disabled".') }
    if ($config.RemoteDebuggingEnabled) { $warn.Add('remote debugging on'); $fixes.Add('Turn off remote debugging when not actively debugging.') }
    $restrictions = @($config.IpSecurityRestrictions | Where-Object { $_ -and $_.Name -ne 'Allow all' })
    if ($app.PublicNetworkAccess -ne 'Disabled' -and $restrictions.Count -eq 0 -and $app.Kind -like '*functionapp*') { $warn.Add('function app reachable from any network'); $fixes.Add('Add access restrictions or a private endpoint if the functions are not meant to be public.') }

    $runtime = Get-Runtime -Config $config
    $endText = ''
    if ($runtime -and $support.ContainsKey($runtime)) {
        $end = [datetime]::ParseExact($support[$runtime], 'yyyy-MM-dd', [Globalization.CultureInfo]::InvariantCulture)
        $endText = $support[$runtime]
        if ($end -lt $today) { $critical.Add("$runtime out of support since $endText"); $fixes.Add('Upgrade the runtime to a supported version and test the app.') }
        elseif (($end - $today).TotalDays -le $WarnDays) { $warn.Add("$runtime support ends $endText"); $fixes.Add('Plan the runtime upgrade before support ends.') }
    }

    [pscustomobject]@{
        App           = $app.Name
        ResourceGroup = $app.ResourceGroup
        Kind          = $app.Kind
        Runtime       = if ($runtime) { $runtime } else { 'unknown' }
        EndOfSupport  = $endText
        Findings      = (@($critical) + @($warn)) -join '; '
        Status        = if ($critical.Count) { 'CRITICAL' } elseif ($warn.Count) { 'WARN' } else { 'OK' }
        Fix           = $fixes -join ' '
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure App Service security: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
