<#
.SYNOPSIS
    Lists users that Microsoft Entra ID Protection currently flags as at risk, with their recent risk
    detections in one line each.

.DESCRIPTION
    Read-only. Reads risky users whose risk is still open (atRisk or confirmedCompromised) and joins
    the risk detections for the last -Days so you can see why each one is flagged (for example
    unfamiliar sign-in properties, leaked credentials, anonymous IP address) without clicking
    through the portal.

    Verdicts:
      CRITICAL  confirmed compromised, or risk level high
      WARN      risk level medium, low or hidden

    Nothing is dismissed or confirmed: that stays a decision for a person.

.PARAMETER Days
    How many days of risk detections to read for context. Default 30.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-RiskyUserSummary.ps1

.EXAMPLE
    .\Get-RiskyUserSummary.ps1 -Days 7 -CsvPath .\risky-users.csv

.NOTES
    Module: Microsoft.Graph.Identity.SignIns. Delegated scopes: IdentityRiskyUser.Read.All,
    IdentityRiskEvent.Read.All. Role: Security Reader or Global Reader.
    Full risk detail needs Microsoft Entra ID P2; without it, detections are limited and the risk
    level can show as "hidden".
    Verified against Microsoft Learn: riskyUser properties and riskState/riskLevel values.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names and IP addresses: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$Days = 30,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Identity.SignIns } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Identity.SignIns -Scope CurrentUser' }
$scopes = 'IdentityRiskyUser.Read.All', 'IdentityRiskEvent.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$riskyUsers = @(Get-MgRiskyUser -All -Filter "riskState eq 'atRisk' or riskState eq 'confirmedCompromised'")
$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
$detections = @{}
if ($riskyUsers.Count) {
    foreach ($detection in @(Get-MgRiskDetection -All -Filter "detectedDateTime ge $since")) {
        if (-not $detections.ContainsKey($detection.UserId)) { $detections[$detection.UserId] = [System.Collections.Generic.List[object]]::new() }
        $detections[$detection.UserId].Add($detection)
    }
}

$rows = foreach ($user in $riskyUsers) {
    $mine = if ($detections.ContainsKey($user.Id)) { @($detections[$user.Id]) } else { @() }
    $latest = @($mine | Sort-Object DetectedDateTime -Descending)
    $types = ($latest | Group-Object RiskEventType | ForEach-Object { "$($_.Name) x$($_.Count)" }) -join '; '
    $ips = (@($latest | ForEach-Object IPAddress | Where-Object { $_ } | Sort-Object -Unique) | Select-Object -First 5) -join '; '
    $status = if ($user.RiskState -eq 'confirmedCompromised' -or $user.RiskLevel -eq 'high') { 'CRITICAL' } else { 'WARN' }
    $hint = if ($status -eq 'CRITICAL') {
        'Reset the password, revoke sessions and check inbox rules and MFA methods; then remediate the risk.'
    } else {
        'Ask the user whether the flagged sign-ins were theirs; require a secure password change if not.'
    }
    [pscustomobject]@{
        Status            = $status
        UserPrincipalName = $user.UserPrincipalName
        DisplayName       = $user.UserDisplayName
        RiskLevel         = $user.RiskLevel
        RiskState         = $user.RiskState
        RiskDetail        = $user.RiskDetail
        RiskUpdated       = $user.RiskLastUpdatedDateTime
        Detections        = $latest.Count
        DetectionTypes    = $types
        RecentIPs         = $ips
        Hint              = $hint
    }
}
$rows = @($rows | Sort-Object @{ Expression = { $_.Status -eq 'CRITICAL' }; Descending = $true }, @{ Expression = 'RiskUpdated'; Descending = $true })

if ($rows.Count) {
    Write-Host ("{0} user(s) at risk: {1} CRITICAL, {2} WARN." -f $rows.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)
} else {
    Write-Host 'OK: no users are currently at risk. (Without Entra ID P2 this list can be incomplete.)'
}

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Risky users</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Risky users</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
