<#
.SYNOPSIS
    Lists unhealthy Microsoft Defender for Cloud recommendations by severity, with the remediation text.

.DESCRIPTION
    Read-only. Reads assessments with Get-AzSecurityAssessment and joins them to the assessment
    metadata (severity, remediation) from Get-AzSecurityAssessmentMetadata.

    Verdicts (from Defender's severity):
      CRITICAL  High
      WARN      Medium
      OK        Low

.PARAMETER Severity
    Only these severities: High, Medium, Low. Default: all.

.PARAMETER Summary
    One row per recommendation with the number of unhealthy resources, instead of one row per resource.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzDefenderRecommendations.ps1 -Summary | Sort-Object UnhealthyResources -Descending

.EXAMPLE
    .\Get-AzDefenderRecommendations.ps1 -Severity High -CsvPath .\defender-high.csv

.NOTES
    Minimum role: Security Reader (or Reader) on the subscription.
    Modules: Az.Accounts, Az.Security. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: PSSecurityAssessment (Id, Name, DisplayName, Status.Code) and
    PSSecurityAssessmentMetadata (Name, Severity, RemediationDescription) checked against the installed
    module. The assessed resource is taken from the assessment Id (the part before
    /providers/Microsoft.Security/assessments/). Large subscriptions can return tens of thousands of
    assessments; use -Summary for a first look.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateSet('High', 'Medium', 'Low')]
    [string[]]$Severity,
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

$metadata = @{}
foreach ($m in @(Get-AzSecurityAssessmentMetadata)) { $metadata[$m.Name] = $m }

$verdict = @{ High = 'CRITICAL'; Medium = 'WARN'; Low = 'OK' }
$rows = foreach ($a in @(Get-AzSecurityAssessment)) {
    if (-not $a.Status -or $a.Status.Code -ne 'Unhealthy') { continue }
    $meta = $metadata[$a.Name]
    $sev = if ($meta -and $meta.Severity) { [string]$meta.Severity } else { 'Unknown' }
    if ($Severity -and $Severity -notcontains $sev) { continue }
    $resourceId = ($a.Id -split '/providers/Microsoft\.Security/assessments/', 2, 'IgnoreCase')[0]
    [pscustomobject]@{
        Recommendation = $a.DisplayName
        Severity       = $sev
        Resource       = ($resourceId -split '/')[-1]
        ResourceGroup  = if ($resourceId -match '/resourceGroups/([^/]+)') { $Matches[1] } else { '' }
        Status         = if ($verdict.ContainsKey($sev)) { $verdict[$sev] } else { 'WARN' }
        Fix            = if ($meta -and $meta.RemediationDescription) { ($meta.RemediationDescription -replace '<[^>]+>', ' ' -replace '\s+', ' ').Trim() } else { 'See the recommendation in Defender for Cloud.' }
        ResourceId     = $resourceId
    }
}
$rows = @($rows)

if ($Summary) {
    $rows = @(
        foreach ($g in ($rows | Group-Object Recommendation)) {
            $first = $g.Group[0]
            [pscustomobject]@{ Recommendation = $first.Recommendation; Severity = $first.Severity; UnhealthyResources = $g.Count; Status = $first.Status; Fix = $first.Fix }
        }
    )
}
$order = @{ CRITICAL = 0; WARN = 1; OK = 2 }
$rows = @($rows | Sort-Object @{ Expression = { $order[$_.Status] } }, Recommendation)
Export-Report -Rows $rows -Title "Defender for Cloud recommendations: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
