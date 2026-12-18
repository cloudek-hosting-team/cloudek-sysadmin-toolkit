<#
.SYNOPSIS
    Turns Microsoft Secure Score into a short to-do list: the improvement actions with the most points
    still available, with user impact, cost and the first step to take.

.DESCRIPTION
    Read-only. Reads the latest Secure Score snapshot and the control profiles (the catalogue of
    improvement actions), joins them, and returns one row per action that is not fully done, sorted
    by the points you would gain.

    Verdicts:
      CRITICAL  not started (0 points) and worth at least -HighValue points
      WARN      partly done, or not started and worth fewer points
      OK        fully done (returned only with -IncludeAll)

    Deprecated actions are skipped.

.PARAMETER Top
    Return only the N actions with the most points available. Default 0 (all).

.PARAMETER HighValue
    Points available at which a not-started action is CRITICAL. Default 5.

.PARAMETER IncludeAll
    Also return actions that are fully done.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-SecureScoreAction.ps1 -Top 15

.EXAMPLE
    .\Get-SecureScoreAction.ps1 -HtmlReport .\secure-score.html

.NOTES
    Module: Microsoft.Graph.Security. Delegated scope: SecurityEvents.Read.All.
    Role: Security Reader or Global Reader.
    Verified against Microsoft Learn: controlScore (controlCategory, controlName, description,
    score) and secureScoreControlProfile (title, maxScore, rank, actionType, service, tier,
    userImpact, implementationCost, remediation, actionUrl, deprecated). The control profile id is
    matched to controlScore.controlName.
    Secure Score updates about once a day; a change you made today shows tomorrow.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 1000)]
    [int]$Top = 0,

    [ValidateRange(1, 100)]
    [int]$HighValue = 5,

    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Security } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Security -Scope CurrentUser' }
$scopes = @('SecurityEvents.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$score = Get-MgSecuritySecureScore -Top 1 | Select-Object -First 1
if (-not $score) { Write-Warning 'No Secure Score was returned. Check your role; new tenants can take a day to get a first score.'; return }
$profiles = @{}
foreach ($controlProfile in @(Get-MgSecuritySecureScoreControlProfile -All)) { $profiles[[string]$controlProfile.Id] = $controlProfile }

function ConvertTo-PlainText([string]$Html) {
    $text = ($Html -replace '<[^>]+>', ' ' -replace '&nbsp;', ' ' -replace '&amp;', '&' -replace '\s+', ' ').Trim()
    if ($text.Length -gt 220) { $text = $text.Substring(0, 217).TrimEnd() + '...' }
    $text
}

$rows = foreach ($control in @($score.ControlScores)) {
    $name = [string]$control.ControlName
    $controlProfile = if ($profiles.ContainsKey($name)) { $profiles[$name] } else { $null }
    if ($controlProfile -and $controlProfile.Deprecated) { continue }
    $max = if ($controlProfile) { [double]$controlProfile.MaxScore } else { 0 }
    $current = [double]$control.Score
    $gap = [math]::Round([math]::Max($max - $current, 0), 2)
    $status = if ($max -gt 0 -and $gap -le 0) { 'OK' } elseif ($current -le 0 -and $gap -ge $HighValue) { 'CRITICAL' } else { 'WARN' }
    if ($status -eq 'OK' -and -not $IncludeAll) { continue }
    [pscustomobject]@{
        Status     = $status
        Action     = $(if ($controlProfile) { $controlProfile.Title } else { $name })
        Category   = $control.ControlCategory
        Service    = $(if ($controlProfile) { $controlProfile.Service } else { '' })
        Points     = $current
        MaxPoints  = $max
        Available  = $gap
        UserImpact = $(if ($controlProfile) { $controlProfile.UserImpact } else { '' })
        Cost       = $(if ($controlProfile) { $controlProfile.ImplementationCost } else { '' })
        Hint       = $(if ($controlProfile -and $controlProfile.Remediation) { ConvertTo-PlainText $controlProfile.Remediation } else { '' })
        Url        = $(if ($controlProfile) { $controlProfile.ActionUrl } else { '' })
    }
}
$rows = @($rows | Sort-Object @{ Expression = 'Available'; Descending = $true }, Action)
if ($Top -gt 0) { $rows = @($rows | Select-Object -First $Top) }

$percent = if ($score.MaxScore) { [math]::Round(100 * $score.CurrentScore / $score.MaxScore, 1) } else { 0 }
Write-Host ("Secure Score {0} of {1} ({2}%) on {3}. {4} action(s) listed, worth {5} point(s)." -f $score.CurrentScore, $score.MaxScore, $percent,
    $score.CreatedDateTime, $rows.Count, [math]::Round((($rows | Measure-Object Available -Sum).Sum), 1))

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Secure Score actions</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Secure Score actions</h1><p>Score $($score.CurrentScore) of $($score.MaxScore) ($percent%). Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
