<#
.SYNOPSIS
    Shows the Microsoft Defender for Cloud secure score, the controls that cost the most points, and
    which Defender plans are turned on.

.DESCRIPTION
    Read-only. Reads the subscription secure score with Get-AzSecuritySecureScore, each security
    control with Get-AzSecuritySecureScoreControl and Defender plan pricing with
    Get-AzSecurityPricing.

    Verdicts:
      Score:    OK at or above -WarnPercent, WARN below it, CRITICAL below -CriticalPercent
      Controls: WARN when the control is missing points (CRITICAL when it is missing 5 or more)
      Plans:    WARN when a plan in -ExpectedPlan is on the Free tier

.PARAMETER WarnPercent
    Default 70.

.PARAMETER CriticalPercent
    Default 50.

.PARAMETER ExpectedPlan
    Defender plans you expect to be on Standard. Default: VirtualMachines, SqlServers, StorageAccounts,
    KeyVaults, Arm. Names are the Get-AzSecurityPricing names.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzDefenderSecureScore.ps1 | Format-Table Section, Name, Value, Status

.NOTES
    Minimum role: Security Reader (or Reader) on the subscription.
    Modules: Az.Accounts, Az.Security. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: PSSecuritySecureScore (DisplayName, CurrentScore, MaxScore, Percentage) and
    PSSecurityPricing (Name, PricingTier, SubPlan) checked against the installed module. Percentage
    is returned as a fraction (0 to 1) by the API and is converted; values above 1 are used as is.
    The secure score is refreshed about every 8 hours.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 100)]
    [int]$WarnPercent = 70,
    [ValidateRange(1, 100)]
    [int]$CriticalPercent = 50,
    [string[]]$ExpectedPlan = @('VirtualMachines', 'SqlServers', 'StorageAccounts', 'KeyVaults', 'Arm'),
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

function ConvertTo-Percent {
    param($Score)
    if ($null -ne $Score.Percentage) {
        $p = [double]$Score.Percentage
        if ($p -le 1) { $p = $p * 100 }
        return [math]::Round($p, 1)
    }
    if ($Score.MaxScore) { return [math]::Round(100 * [double]$Score.CurrentScore / [double]$Score.MaxScore, 1) }
    return $null
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$rows = [System.Collections.Generic.List[object]]::new()

try {
    foreach ($score in @(Get-AzSecuritySecureScore)) {
        $percent = ConvertTo-Percent $score
        $status = if ($null -eq $percent) { 'UNKNOWN' } elseif ($percent -lt $CriticalPercent) { 'CRITICAL' } elseif ($percent -lt $WarnPercent) { 'WARN' } else { 'OK' }
        $rows.Add([pscustomobject]@{ Section = 'Secure score'; Name = $score.DisplayName; Value = "$($score.CurrentScore) of $($score.MaxScore) ($percent%)"; MissingPoints = [double]$score.MaxScore - [double]$score.CurrentScore; Status = $status
                Fix = if ($status -eq 'OK') { '' } else { 'Work through the controls below with the most missing points first.' } })
    }
} catch {
    $rows.Add([pscustomobject]@{ Section = 'Secure score'; Name = ''; Value = ''; MissingPoints = $null; Status = 'UNKNOWN'; Fix = "Could not read the secure score: $($_.Exception.Message). Is the Microsoft.Security provider registered?" })
}

try {
    $controls = @(Get-AzSecuritySecureScoreControl | Where-Object { $_.MaxScore -gt 0 } | Sort-Object { [double]$_.MaxScore - [double]$_.CurrentScore } -Descending)
    foreach ($c in $controls) {
        $missing = [math]::Round([double]$c.MaxScore - [double]$c.CurrentScore, 2)
        $status = if ($missing -ge 5) { 'CRITICAL' } elseif ($missing -gt 0) { 'WARN' } else { 'OK' }
        $rows.Add([pscustomobject]@{ Section = 'Control'; Name = $c.DisplayName; Value = "$($c.CurrentScore) of $($c.MaxScore)"; MissingPoints = $missing; Status = $status
                Fix = if ($missing -gt 0) { 'Open Defender for Cloud > Recommendations, filter by this control and fix the unhealthy resources (see Get-AzDefenderRecommendations.ps1).' } else { '' } })
    }
} catch {
    Write-Warning "Could not read secure score controls: $($_.Exception.Message)"
}

try {
    foreach ($plan in @(Get-AzSecurityPricing)) {
        $expected = $ExpectedPlan -contains $plan.Name
        $status = if ($plan.PricingTier -eq 'Standard') { 'OK' } elseif ($expected) { 'WARN' } else { 'OK' }
        $rows.Add([pscustomobject]@{ Section = 'Defender plan'; Name = $plan.Name; Value = (@($plan.PricingTier, $plan.SubPlan) | Where-Object { $_ }) -join ' / '; MissingPoints = $null; Status = $status
                Fix = if ($status -eq 'WARN') { 'Turn on this Defender plan (Environment settings > Defender plans) or record why it is not needed; plans are billed per resource.' } else { '' } })
    }
} catch {
    Write-Warning "Could not read Defender plans: $($_.Exception.Message)"
}

$result = $rows.ToArray()
Export-Report -Rows $result -Title "Defender for Cloud secure score: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$result
