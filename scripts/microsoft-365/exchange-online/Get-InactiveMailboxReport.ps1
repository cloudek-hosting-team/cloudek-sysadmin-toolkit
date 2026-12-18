<#
.SYNOPSIS
    Finds mailboxes with no user activity (read, send, create) for a set number of days, using the
    Microsoft 365 mailbox usage report.

.DESCRIPTION
    Read-only. Uses the Microsoft Graph mailbox usage detail report, which already holds each
    mailbox's last activity date and size, so it is fast even in large tenants (one download, no
    per-mailbox calls). Typical uses: leavers whose mailbox still has a licence, test mailboxes
    nobody remembers, and mailboxes to convert to shared before removing a licence.

    Verdicts:
      WARN  no activity for -Days, or no activity ever recorded and created more than -Days ago
    Only findings are returned. Deleted mailboxes in the report are skipped.

    If your tenant hides user names in usage reports, the names come back as random strings; the
    script warns about this. An admin can change it under Settings > Org settings > Reports.

.PARAMETER Days
    Days without activity before a mailbox counts as inactive. Default 90.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-InactiveMailboxReport.ps1 -Days 60

.EXAMPLE
    .\Get-InactiveMailboxReport.ps1 -CsvPath .\inactive-mailboxes.csv

.NOTES
    Module: Microsoft.Graph.Reports. Delegated scope: Reports.Read.All.
    Role: Reports Reader or Global Reader.
    Verified against Microsoft Learn: getMailboxUsageDetail (period D180, CSV columns User Principal
    Name, Display Name, Is Deleted, Created Date, Last Activity Date, Item Count, Storage Used (Byte)).
    Report data is usually 24-48 hours old. Activity means the mailbox owner's own actions; a shared
    mailbox used through delegation can show no activity even when people use it.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains mailbox names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$Days = 90,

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

$file = Join-Path ([System.IO.Path]::GetTempPath()) ("mailbox-usage-{0}.csv" -f [guid]::NewGuid())
try {
    Get-MgReportMailboxUsageDetail -Period D180 -OutFile $file
    $report = @(Import-Csv -LiteralPath $file)
} finally {
    if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
}

$live = @($report | Where-Object { $_.'Is Deleted' -ne 'True' })
if (-not $live.Count) { Write-Warning 'The usage report returned no mailboxes, so nothing was checked.' }
if ($live.Count -and -not @($live | Where-Object { $_.'User Principal Name' -like '*@*' }).Count) {
    Write-Warning 'User names in the report are concealed. Turn off "Display concealed user, group, and site names in all reports" to see real names.'
}

$now = Get-Date
$rows = foreach ($mailbox in $live) {
    $lastText = $mailbox.'Last Activity Date'
    $createdText = $mailbox.'Created Date'
    $last = if ($lastText) { [datetime]$lastText } else { $null }
    $created = if ($createdText) { [datetime]$createdText } else { $null }
    $since = if ($last) { $last } else { $created }
    if (-not $since -or ($now - $since).TotalDays -lt $Days) { continue }
    $bytes = 0.0; [void][double]::TryParse("$($mailbox.'Storage Used (Byte)')", [ref]$bytes)
    [pscustomobject]@{
        Status       = 'WARN'
        Mailbox      = $mailbox.'User Principal Name'
        DisplayName  = $mailbox.'Display Name'
        LastActivity = $last
        Created      = $created
        DaysInactive = [int]($now - $since).TotalDays
        Items        = $mailbox.'Item Count'
        UsedGB       = [math]::Round($bytes / 1GB, 2)
        Finding      = $(if ($last) { 'No activity since last activity date' } else { 'No activity ever recorded' })
        Hint         = 'Confirm the owner has left or no longer needs it; convert to a shared mailbox (under 50 GB, no licence needed) or remove it per your retention policy.'
    }
}
$rows = @($rows | Sort-Object DaysInactive -Descending)

Write-Host ("Checked {0} mailbox(es): {1} with no activity for {2}+ days." -f $live.Count, $rows.Count, $Days)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains mailbox names)" }
if ($HtmlReport) {
    $head = '<title>Inactive mailboxes</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Inactive mailboxes ($Days+ days)</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
