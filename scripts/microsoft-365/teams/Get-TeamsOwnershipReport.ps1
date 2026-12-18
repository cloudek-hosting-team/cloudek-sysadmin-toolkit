<#
.SYNOPSIS
    Finds orphaned and fragile teams: no owner, only disabled owners, a single owner, no activity for
    months, and public teams with guests.

.DESCRIPTION
    Read-only. A team without a working owner cannot add members, approve guests or renew its
    expiration, and an inactive team keeps its files and guest access forever. For every team the
    script reads the owners (with whether their account is enabled), the member and guest counts,
    and the team's last activity date from the Microsoft 365 Teams activity report.

    Verdicts:
      CRITICAL  no owner, or every owner's account is disabled
      WARN      only one enabled owner; no activity for -InactiveDays; a public team that has guests
      OK        none of the above (returned only with -IncludeAll)

.PARAMETER InactiveDays
    Days without team activity before WARN. Default 90.

.PARAMETER SkipActivity
    Do not download the activity report (no Reports.Read.All needed; no inactivity check).

.PARAMETER IncludeAll
    Also return teams with no finding.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-TeamsOwnershipReport.ps1

.EXAMPLE
    .\Get-TeamsOwnershipReport.ps1 -InactiveDays 180 -IncludeAll -CsvPath .\teams.csv

.NOTES
    Modules: Microsoft.Graph.Groups, Microsoft.Graph.Reports.
    Delegated scopes: Group.Read.All, User.Read.All (owner account state), Reports.Read.All
    (activity). Role: Global Reader, Teams Administrator or Reports Reader for the activity part.
    Verified against Microsoft Learn: listing teams with the resourceProvisioningOptions filter,
    and the getTeamsTeamActivityDetail columns Team Id and Last Activity Date. The cmdlet name
    Get-MgReportTeamActivityDetail was checked against the installed Graph SDK (2.38).
    If report names are concealed in your tenant, Team Id still matches.
    Speed: two calls per team.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$InactiveDays = 90,

    [switch]$SkipActivity,

    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Groups', 'Microsoft.Graph.Reports') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = @('Group.Read.All', 'User.Read.All') + @($(if (-not $SkipActivity) { 'Reports.Read.All' }))
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$activity = @{}
if (-not $SkipActivity) {
    $file = Join-Path ([System.IO.Path]::GetTempPath()) ("teams-activity-{0}.csv" -f [guid]::NewGuid())
    try {
        Get-MgReportTeamActivityDetail -Period D180 -OutFile $file
        foreach ($line in @(Import-Csv -LiteralPath $file)) { if ($line.'Team Id') { $activity[$line.'Team Id'] = $line } }
    } finally {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
}

$teams = @(Get-MgGroup -All -Filter "resourceProvisioningOptions/Any(x:x eq 'Team')" -Property 'Id', 'DisplayName', 'Visibility', 'CreatedDateTime')
if (-not $teams.Count) { Write-Warning 'No teams were returned, so nothing was checked.' } else { Write-Host "Checking $($teams.Count) team(s)." }

$now = Get-Date
$rows = foreach ($team in $teams) {
    $owners = @(Get-MgGroupOwnerAsUser -GroupId $team.Id -All -Property 'Id', 'UserPrincipalName', 'AccountEnabled')
    $members = @(Get-MgGroupMemberAsUser -GroupId $team.Id -All -Property 'Id', 'UserType')
    $enabledOwners = @($owners | Where-Object { $_.AccountEnabled })
    $guests = @($members | Where-Object { $_.UserType -eq 'Guest' }).Count

    $last = $null
    if ($activity.ContainsKey([string]$team.Id) -and $activity[[string]$team.Id].'Last Activity Date') { $last = [datetime]$activity[[string]$team.Id].'Last Activity Date' }
    $idleSince = if ($last) { $last } else { $team.CreatedDateTime }
    $idleDays = if ($idleSince) { [int]($now - $idleSince).TotalDays } else { $null }

    $findings = [System.Collections.Generic.List[string]]::new(); $hints = [System.Collections.Generic.List[string]]::new(); $status = 'OK'
    if (-not $owners.Count) { $status = 'CRITICAL'; $findings.Add('no owner'); $hints.Add('Assign at least two owners (ask the most active member, or the manager).') }
    elseif (-not $enabledOwners.Count) { $status = 'CRITICAL'; $findings.Add('all owners disabled'); $hints.Add('Every owner has left: assign new owners before the team expires or is misused.') }
    elseif ($enabledOwners.Count -eq 1) { $status = 'WARN'; $findings.Add('single owner'); $hints.Add('Add a second owner so the team survives one person leaving.') }
    if (-not $SkipActivity -and $null -ne $idleDays -and $idleDays -ge $InactiveDays) {
        if ($status -eq 'OK') { $status = 'WARN' }
        $findings.Add($(if ($last) { "no activity for $idleDays days" } else { "no activity recorded; created $idleDays days ago" }))
        $hints.Add('Ask the owners whether to archive the team; apply an expiration or retention policy.')
    }
    if ("$($team.Visibility)" -eq 'Public' -and $guests) {
        if ($status -eq 'OK') { $status = 'WARN' }
        $findings.Add("public team with $guests guest(s)"); $hints.Add('Make the team private, or confirm anyone in the organisation may join a team that guests can see.')
    }

    if ($status -eq 'OK' -and -not $IncludeAll) { continue }
    [pscustomobject]@{
        Status       = $status
        Team         = $team.DisplayName
        Visibility   = $team.Visibility
        Owners       = (@($owners | ForEach-Object { if ($_.AccountEnabled) { $_.UserPrincipalName } else { "$($_.UserPrincipalName) (disabled)" } }) -join '; ')
        Members      = $members.Count
        Guests       = $guests
        LastActivity = $last
        Findings     = $findings -join '; '
        Hint         = $hints -join ' '
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Team)

Write-Host ("{0} CRITICAL, {1} WARN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Teams ownership</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Teams ownership and activity</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
