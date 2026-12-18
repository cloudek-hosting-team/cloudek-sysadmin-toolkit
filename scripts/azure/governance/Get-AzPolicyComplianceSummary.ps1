<#
.SYNOPSIS
    Summarises Azure Policy compliance: which policies have non-compliant resources, and how many.

.DESCRIPTION
    Read-only. Reads the latest policy states for the current subscription with Get-AzPolicyState
    and groups the non-compliant ones by assignment and policy.

    Verdicts:
      OK        no non-compliant resources were returned
      WARN      the policy has non-compliant resources
      CRITICAL  the policy has non-compliant resources and its category is in -CriticalCategory

.PARAMETER CriticalCategory
    Policy definition categories treated as CRITICAL. Default: Security Center, Key Vault.

.PARAMETER Top
    Maximum number of non-compliant policy states to read. Default 5000.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzPolicyComplianceSummary.ps1 | Sort-Object NonCompliantResources -Descending | Select-Object -First 20

.NOTES
    Minimum role: Reader on the subscription.
    Modules: Az.Accounts, Az.PolicyInsights. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: Get-AzPolicyState -Filter/-Top and the properties ComplianceState, PolicyAssignmentName,
    PolicyAssignmentId, PolicyDefinitionName, PolicyDefinitionCategory, PolicySetDefinitionName,
    PolicyDefinitionAction and ResourceId checked against the installed module. Policy states are
    refreshed by Azure about once a day; a new assignment can take up to 30 minutes to evaluate.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string[]]$CriticalCategory = @('Security Center', 'Key Vault'),
    [ValidateRange(1, 100000)]
    [int]$Top = 5000,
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

$states = @(Get-AzPolicyState -SubscriptionId $context.Subscription.Id -Filter "ComplianceState eq 'NonCompliant'" -Top $Top)
if ($states.Count -ge $Top) { Write-Warning "Read the maximum of $Top policy states; counts may be incomplete. Raise -Top to read more." }

$rows = @(
    foreach ($group in ($states | Group-Object PolicyAssignmentId, PolicyDefinitionName)) {
        $first = $group.Group[0]
        $category = [string]$first.PolicyDefinitionCategory
        $critical = $CriticalCategory -contains $category
        [pscustomobject]@{
            Assignment            = $first.PolicyAssignmentName
            Initiative            = $first.PolicySetDefinitionName
            Policy                = $first.PolicyDefinitionName
            Category              = $category
            Effect                = $first.PolicyDefinitionAction
            NonCompliantResources = @($group.Group.ResourceId | Sort-Object -Unique).Count
            ExampleResource       = $first.ResourceId
            Status                = if ($critical) { 'CRITICAL' } else { 'WARN' }
            Fix                   = 'Open the assignment in Azure Policy > Compliance, fix the listed resources or create a remediation task (deployIfNotExists/modify), or add a documented exemption.'
        }
    }
)
if ($rows.Count -eq 0) {
    $rows = @([pscustomobject]@{ Assignment = ''; Initiative = ''; Policy = ''; Category = ''; Effect = ''; NonCompliantResources = 0; ExampleResource = ''; Status = 'OK'; Fix = 'No non-compliant resources returned. If no policy is assigned, assign the Microsoft cloud security benchmark initiative.' })
}
Export-Report -Rows $rows -Title "Azure Policy compliance: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
