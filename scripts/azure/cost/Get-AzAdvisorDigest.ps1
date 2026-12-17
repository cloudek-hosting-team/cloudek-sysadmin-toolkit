<#
.SYNOPSIS
    Turns Azure Advisor recommendations into a short, sorted to-do list, or a count by category.

.DESCRIPTION
    Read-only. Reads Advisor recommendations for the current subscription with
    Get-AzAdvisorRecommendation. Advisor covers cost, security, reliability (HighAvailability),
    operational excellence and performance.

    Verdicts (from Advisor's own impact rating):
      CRITICAL  High impact
      WARN      Medium impact
      OK        Low impact

.PARAMETER Category
    Only these categories: Cost, Security, HighAvailability, OperationalExcellence, Performance.

.PARAMETER Summary
    Return one row per category and impact with a count, instead of one row per recommendation.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzAdvisorDigest.ps1 -Summary

.EXAMPLE
    .\Get-AzAdvisorDigest.ps1 -Category Cost, HighAvailability -HtmlReport .\advisor.html

.NOTES
    Minimum role: Reader on the subscription.
    Modules: Az.Accounts, Az.Advisor (version 2 or later). Run Connect-AzAccount and pick the
    subscription with Set-AzContext before running.
    Verified: properties Category, Impact, ImpactedField, ImpactedValue, ShortDescriptionProblem,
    ShortDescriptionSolution, ResourceMetadataResourceId, LastUpdated and LearnMoreLink checked
    against Az.Advisor 2.x. Advisor refreshes most recommendations about once a day; dismissed or
    postponed recommendations are not returned.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateSet('Cost', 'Security', 'HighAvailability', 'OperationalExcellence', 'Performance')]
    [string[]]$Category,
    [switch]$Summary,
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

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$verdict = @{ High = 'CRITICAL'; Medium = 'WARN'; Low = 'OK' }
$order = @{ High = 0; Medium = 1; Low = 2 }

$recommendations = @(Get-AzAdvisorRecommendation | Where-Object { -not $Category -or $Category -contains $_.Category })

$rows = @(
    foreach ($r in $recommendations) {
        $status = if ($verdict.ContainsKey([string]$r.Impact)) { $verdict[[string]$r.Impact] } else { 'WARN' }
        [pscustomobject]@{
            Category    = $r.Category
            Impact      = $r.Impact
            Problem     = $r.ShortDescriptionProblem
            Resource    = if ($r.ImpactedValue) { "$($r.ImpactedField): $($r.ImpactedValue)" } else { $r.ResourceMetadataResourceId }
            Status      = $status
            Fix         = $r.ShortDescriptionSolution
            LearnMore   = $r.LearnMoreLink
            LastUpdated = $r.LastUpdated
            ResourceId  = $r.ResourceMetadataResourceId
        }
    }
) | Sort-Object { $order[[string]$_.Impact] }, Category, Problem

if ($Summary) {
    $rows = @(
        foreach ($g in ($rows | Group-Object Category, Impact)) {
            $first = $g.Group[0]
            [pscustomobject]@{
                Category        = $first.Category
                Impact          = $first.Impact
                Recommendations = $g.Count
                Problems        = @($g.Group.Problem | Sort-Object -Unique).Count
                Status          = $first.Status
                Fix             = 'Run without -Summary to see each recommendation and its fix.'
            }
        }
    )
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure Advisor digest: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
