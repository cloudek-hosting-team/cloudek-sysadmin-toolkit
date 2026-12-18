<#
.SYNOPSIS
    One digest of Microsoft 365 service health and the message centre: what is broken now, and what
    changes are coming that need action.

.DESCRIPTION
    Read-only. Before you troubleshoot a "Teams is slow" ticket, check whether Microsoft already
    knows. The script reads:

      Service health   open incidents and advisories per service (not resolved)
      Message centre   posts from the last -Days, with category, severity, major change flag and
                       the "act by" date

    Verdicts:
      CRITICAL  an open incident (classification incident); a message centre post with severity
                critical, or with an act-by date within -ActWithinDays days
      WARN      an open advisory; a major change, a high-severity post, or a "plan for change" post
      OK        other message centre posts (returned only with -IncludeAll)

.PARAMETER Days
    Message centre posts updated in the last N days. Default 14.

.PARAMETER ActWithinDays
    Act-by dates within this many days are CRITICAL. Default 30.

.PARAMETER Service
    Only show these services (as named in service health, for example "Exchange Online").

.PARAMETER IncludeAll
    Also return informational message centre posts.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-ServiceHealthDigest.ps1

.EXAMPLE
    .\Get-ServiceHealthDigest.ps1 -Service 'Exchange Online', 'Microsoft Teams' -Days 30 -HtmlReport .\digest.html

.NOTES
    Module: Microsoft.Graph.Devices.ServiceAnnouncement.
    Delegated scopes: ServiceHealth.Read.All, ServiceMessage.Read.All.
    Role: Service Support Administrator, Message Center Reader or Global Reader.
    Verified against Microsoft Learn: serviceHealthIssue (classification advisory/incident, status,
    isResolved, service, impactDescription) and serviceUpdateMessage (category preventOrFixIssue/
    planForChange/stayInformed, severity normal/high/critical, isMajorChange,
    actionRequiredByDateTime, services).
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 365)]
    [int]$Days = 14,

    [ValidateRange(1, 365)]
    [int]$ActWithinDays = 30,

    [string[]]$Service,

    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Devices.ServiceAnnouncement } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Devices.ServiceAnnouncement -Scope CurrentUser' }
$scopes = 'ServiceHealth.Read.All', 'ServiceMessage.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

function Test-Service($Names, [string[]]$Wanted) { if (-not $Wanted) { return $true }; foreach ($name in @($Names)) { if ("$name" -in $Wanted) { return $true } }; $false }

$now = Get-Date
$rows = [System.Collections.Generic.List[object]]::new()

foreach ($issue in @(Get-MgServiceAnnouncementIssue -All -Filter 'isResolved eq false')) {
    if (-not (Test-Service $issue.Service $Service)) { continue }
    $incident = "$($issue.Classification)" -eq 'incident'
    $rows.Add([pscustomobject]@{
            Status   = $(if ($incident) { 'CRITICAL' } else { 'WARN' })
            Source   = 'Service health'
            Id       = $issue.Id
            Service  = $issue.Service
            Title    = $issue.Title
            Kind     = "$($issue.Classification) / $($issue.Status)"
            Started  = $issue.StartDateTime
            ActBy    = $null
            Hint     = $(if ($incident) { "Microsoft is working on it: tell affected users and link to $($issue.Id) instead of troubleshooting locally." } else { 'Limited impact: check whether the described feature matches your tickets.' })
        })
}

$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
foreach ($message in @(Get-MgServiceAnnouncementMessage -All -Filter "lastModifiedDateTime ge $since")) {
    if (-not (Test-Service $message.Services $Service)) { continue }
    $actBy = $message.ActionRequiredByDateTime
    $severity = "$($message.Severity)"
    $category = "$($message.Category)"
    $status = 'OK'; $hint = ''
    if ($severity -eq 'critical' -or ($actBy -and ($actBy - $now).TotalDays -le $ActWithinDays)) {
        $status = 'CRITICAL'; $hint = $(if ($actBy) { "Action needed by $($actBy.ToString('yyyy-MM-dd')): read the post and plan the change now." } else { 'Critical post: read it today.' })
    } elseif ($message.IsMajorChange -or $severity -eq 'high' -or $category -eq 'planForChange') {
        $status = 'WARN'; $hint = 'Plan for this change and tell the people it affects.'
    }
    if ($status -eq 'OK' -and -not $IncludeAll) { continue }
    $rows.Add([pscustomobject]@{
            Status  = $status
            Source  = 'Message centre'
            Id      = $message.Id
            Service = (@($message.Services) -join ', ')
            Title   = $message.Title
            Kind    = "$category / $severity$(if ($message.IsMajorChange) { ' / major change' })"
            Started = $message.StartDateTime
            ActBy   = $actBy
            Hint    = $hint
        })
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Source, @{ Expression = 'Started'; Descending = $true })

$health = @(Get-MgServiceAnnouncementHealthOverview -All | Where-Object { (Test-Service $_.Service $Service) -and "$($_.Status)" -ne 'serviceOperational' })
if ($health.Count) { Write-Host ("Services not fully operational: {0}" -f (($health | ForEach-Object { "$($_.Service) ($($_.Status))" }) -join '; ')) }
else { Write-Host 'OK: every service reports serviceOperational.' }
Write-Host ("{0} CRITICAL, {1} WARN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Service health digest</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Service health and message centre</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
