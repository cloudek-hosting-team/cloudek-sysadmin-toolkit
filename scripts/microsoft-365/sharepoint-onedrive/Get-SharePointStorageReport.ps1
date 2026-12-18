<#
.SYNOPSIS
    Shows SharePoint site or OneDrive storage use from the Microsoft 365 usage reports: the biggest
    consumers, sites close to their quota, and sites or OneDrives nobody has used for months.

.DESCRIPTION
    Read-only. Downloads one usage report (no per-site calls), so it is quick even with thousands of
    sites:

      -Workload SharePoint   getSharePointSiteUsageDetail (one row per site)
      -Workload OneDrive     getOneDriveUsageAccountDetail (one row per OneDrive)

    Verdicts:
      CRITICAL  storage at or above -CriticalPercent of the site's allocated quota
      WARN      at or above -WarnPercent; or no activity for -InactiveDays
      OK        none of the above (returned only with -IncludeAll)

    Deleted sites are skipped. The report is usually 24-48 hours old.

.PARAMETER Workload
    SharePoint (default) or OneDrive.

.PARAMETER WarnPercent
    Percent of allocated storage for WARN. Default 80.

.PARAMETER CriticalPercent
    Percent of allocated storage for CRITICAL. Default 95.

.PARAMETER InactiveDays
    Days without activity before WARN. Default 180.

.PARAMETER Top
    Also print the N largest sites or OneDrives to the screen. Default 10.

.PARAMETER IncludeAll
    Return every site, not only findings.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-SharePointStorageReport.ps1

.EXAMPLE
    .\Get-SharePointStorageReport.ps1 -Workload OneDrive -InactiveDays 90 -CsvPath .\onedrive.csv

.NOTES
    Module: Microsoft.Graph.Reports. Delegated scope: Reports.Read.All.
    Role: Reports Reader, SharePoint Administrator or Global Reader.
    Verified against Microsoft Learn: CSV columns of getSharePointSiteUsageDetail (Site URL,
    Owner Display Name, Owner Principal Name, Is Deleted, Last Activity Date, File Count, Storage Used
    (Byte), Storage Allocated (Byte), Root Web Template) and getOneDriveUsageAccountDetail.
    If report names are concealed in your tenant, URLs and owners come back hidden.
    Tenant-wide storage is not in these reports; see the SharePoint admin centre for the total.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateSet('SharePoint', 'OneDrive')]
    [string]$Workload = 'SharePoint',

    [ValidateRange(1, 100)]
    [int]$WarnPercent = 80,

    [ValidateRange(1, 100)]
    [int]$CriticalPercent = 95,

    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 180,

    [ValidateRange(0, 1000)]
    [int]$Top = 10,

    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Reports } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Reports -Scope CurrentUser' }
$scopes = @('Reports.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$file = Join-Path ([System.IO.Path]::GetTempPath()) ("{0}-usage-{1}.csv" -f $Workload.ToLowerInvariant(), [guid]::NewGuid())
try {
    if ($Workload -eq 'SharePoint') { Get-MgReportSharePointSiteUsageDetail -Period D180 -OutFile $file }
    else { Get-MgReportOneDriveUsageAccountDetail -Period D180 -OutFile $file }
    $report = @(Import-Csv -LiteralPath $file | Where-Object { $_.'Is Deleted' -ne 'True' })
} finally {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
}
if (-not $report.Count) { Write-Warning 'The usage report returned no sites, so nothing was checked.' }

function ConvertTo-Number([string]$Text) { $value = 0.0; if ([double]::TryParse($Text, [ref]$value)) { $value } else { 0.0 } }

$now = Get-Date
$all = foreach ($site in $report) {
    $used = ConvertTo-Number $site.'Storage Used (Byte)'
    $allocated = ConvertTo-Number $site.'Storage Allocated (Byte)'
    $percent = if ($allocated -gt 0) { [math]::Round(100 * $used / $allocated, 1) } else { $null }
    $last = if ($site.'Last Activity Date') { [datetime]$site.'Last Activity Date' } else { $null }
    $idle = if ($last) { [int]($now - $last).TotalDays } else { $null }

    $findings = [System.Collections.Generic.List[string]]::new(); $hints = [System.Collections.Generic.List[string]]::new(); $status = 'OK'
    if ($null -ne $percent -and $percent -ge $CriticalPercent) { $status = 'CRITICAL'; $findings.Add("$percent% of quota"); $hints.Add('Raise the site quota or clean up (large files, version history, recycle bin).') }
    elseif ($null -ne $percent -and $percent -ge $WarnPercent) { $status = 'WARN'; $findings.Add("$percent% of quota"); $hints.Add('Plan a quota increase or a clean-up before uploads fail.') }
    if (-not $last -or $idle -ge $InactiveDays) {
        if ($status -eq 'OK') { $status = 'WARN' }
        $findings.Add($(if ($last) { "no activity for $idle days" } else { 'no activity recorded' }))
        $hints.Add($(if ($Workload -eq 'OneDrive') { 'Check whether the owner has left; apply your OneDrive retention process.' } else { 'Ask the owner whether to archive the site; check its sharing before you keep it.' }))
    }
    [pscustomobject]@{
        Status       = $status
        Url          = $site.'Site URL'
        Owner        = $site.'Owner Principal Name'
        UsedGB       = [math]::Round($used / 1GB, 2)
        AllocatedGB  = [math]::Round($allocated / 1GB, 2)
        PercentUsed  = $percent
        Files        = $site.'File Count'
        LastActivity = $last
        Findings     = $findings -join '; '
        Hint         = $hints -join ' '
    }
}
$all = @($all)
if ($Top -gt 0 -and $all.Count) {
    Write-Host "Largest $Workload storage:"
    $all | Sort-Object UsedGB -Descending | Select-Object -First $Top Url, Owner, UsedGB, PercentUsed | Format-Table -AutoSize | Out-Host
}
$rows = @($all | Where-Object { $IncludeAll -or $_.Status -ne 'OK' } | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, @{ Expression = 'UsedGB'; Descending = $true })

Write-Host ("{0} {1} site(s), {2:N1} GB used in total: {3} CRITICAL, {4} WARN." -f $all.Count, $Workload, (($all | Measure-Object UsedGB -Sum).Sum),
    @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Storage report</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>$Workload storage</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
