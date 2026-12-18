<#
.SYNOPSIS
    Finds enabled Entra ID user accounts that have not signed in for a set number of days.

.DESCRIPTION
    Read-only. Reads every member account's sign-in activity from Microsoft Graph (last interactive,
    last non-interactive and last successful sign-in) and reports accounts that look abandoned.
    Enabled but unused accounts are an easy target for password spraying, and licensed ones cost
    money every month. Accounts that never signed in are judged by their creation date, so a user
    created last week is not flagged.

    Verdicts: WARN = no sign-in for -Days; CRITICAL = no sign-in for a year, or never signed in and
    created more than -Days ago. Only findings are returned; the summary says how many were checked.

.PARAMETER Days
    Days without any sign-in before an account counts as inactive. Default 90.

.PARAMETER IncludeGuests
    Also check guest accounts. Left out by default; Get-GuestAccountReport.ps1 covers guests.

.PARAMETER CsvPath
    Optional path for a CSV copy of the findings.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the findings.

.EXAMPLE
    .\Get-InactiveUserReport.ps1 -Days 60 -CsvPath .\inactive-users.csv

.EXAMPLE
    .\Get-InactiveUserReport.ps1 | Where-Object Licensed | Sort-Object DaysInactive -Descending

.NOTES
    Module: Microsoft.Graph.Users. Delegated scopes: User.Read.All, AuditLog.Read.All.
    Role: Global Reader or Reports Reader. Sign-in activity needs Microsoft Entra ID P1 or P2.
    Sign-in activity can lag by a few hours, and accounts used only by on-premises AD (no cloud
    sign-in) will look inactive here: check them in Active Directory before you act.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$Days = 90,

    [switch]$IncludeGuests,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Users } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Users -Scope CurrentUser' }
$scopes = 'User.Read.All', 'AuditLog.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$now = Get-Date
$properties = 'Id', 'DisplayName', 'UserPrincipalName', 'UserType', 'AccountEnabled', 'CreatedDateTime', 'AssignedLicenses', 'SignInActivity'
$users = @(Get-MgUser -All -Property $properties | Where-Object AccountEnabled)
if (-not $IncludeGuests) { $users = @($users | Where-Object { $_.UserType -ne 'Guest' }) }
if (-not $users.Count) { Write-Warning 'No enabled users were returned, so nothing was checked. Check your role and the tenant you signed in to.' }

$rows = foreach ($user in $users) {
    $activity = $user.SignInActivity
    $dates = @()
    if ($activity) {
        $dates = @($activity.LastSignInDateTime, $activity.LastNonInteractiveSignInDateTime, $activity.LastSuccessfulSignInDateTime | Where-Object { $_ })
    }
    $last = if ($dates.Count) { ($dates | Sort-Object -Descending)[0] } else { $null }
    $since = if ($last) { $last } else { $user.CreatedDateTime }
    if (-not $since) { continue }
    $idle = [int]($now - $since).TotalDays
    if ($idle -lt $Days) { continue }

    $licensed = @($user.AssignedLicenses).Count -gt 0
    $status = if (-not $last -or $idle -ge 365) { 'CRITICAL' } else { 'WARN' }
    $finding = if ($last) { "No sign-in for $idle days" } else { "Never signed in; created $idle days ago" }
    $hint = if ($licensed) { 'Confirm with the manager, then block sign-in and reclaim the licence.' } else { 'Confirm with the manager, then block sign-in or delete the account.' }
    [pscustomobject]@{
        Status            = $status
        UserPrincipalName = $user.UserPrincipalName
        DisplayName       = $user.DisplayName
        UserType          = $user.UserType
        Licensed          = $licensed
        LastSignIn        = $last
        Created           = $user.CreatedDateTime
        DaysInactive      = $idle
        Finding           = $finding
        Hint              = $hint
    }
}
$rows = @($rows | Sort-Object DaysInactive -Descending)

Write-Host ("Checked {0} enabled account(s): {1} inactive for {2}+ days ({3} CRITICAL, {4} licensed)." -f $users.Count, $rows.Count, $Days,
    @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Licensed).Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Inactive users</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Inactive users ($Days+ days)</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
