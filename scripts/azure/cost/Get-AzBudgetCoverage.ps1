<#
.SYNOPSIS
    Checks that the subscription has a cost budget with alerts, and how much of each budget is spent.

.DESCRIPTION
    Read-only. Reads budgets with Get-AzConsumptionBudget at the subscription scope and, optionally,
    for each resource group. A budget does not stop spending; it sends an email when spend crosses
    a threshold, which is often the only early warning of a runaway resource.

    Verdicts:
      OK        budget with at least one notification, spend below -WarnPercent of the amount
      WARN      no budget, a budget with no notification, or spend at or above -WarnPercent
      CRITICAL  spend at or above 100% of the budget amount

.PARAMETER IncludeResourceGroups
    Also list budgets set on resource groups.

.PARAMETER WarnPercent
    Default 80.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzBudgetCoverage.ps1 -IncludeResourceGroups

.NOTES
    Minimum role: Cost Management Reader (or Reader) on the subscription. Budgets are not available
    for every offer type (for example some sponsored or CSP subscriptions); those show UNKNOWN.
    Modules: Az.Accounts, Az.Billing, Az.Resources. Run Connect-AzAccount and pick the subscription
    with Set-AzContext before running.
    Verified: Get-AzConsumptionBudget returns Name, Amount, TimeGrain, CurrentSpend and Notification,
    checked against the installed module. CurrentSpend.Amount is read defensively and not re-checked
    against a live budget.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [switch]$IncludeResourceGroups,
    [ValidateRange(1, 100)]
    [int]$WarnPercent = 80,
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

function ConvertTo-BudgetRow {
    param($Budget, [string]$Scope, [int]$WarnAt)
    $spent = $null
    if ($Budget.PSObject.Properties['CurrentSpend'] -and $Budget.CurrentSpend -and $Budget.CurrentSpend.PSObject.Properties['Amount']) { $spent = [double]$Budget.CurrentSpend.Amount }
    $notifications = 0
    if ($Budget.PSObject.Properties['Notification'] -and $Budget.Notification) { $notifications = @($Budget.Notification.Keys).Count }
    $percent = if ($null -ne $spent -and $Budget.Amount -gt 0) { [math]::Round(100 * $spent / [double]$Budget.Amount, 1) } else { $null }
    $status = 'OK'; $fix = ''
    if ($null -ne $percent -and $percent -ge 100) { $status = 'CRITICAL'; $fix = 'Budget exceeded: run Get-AzCostByResourceGroup.ps1 to find what grew.' }
    elseif ($null -ne $percent -and $percent -ge $WarnAt) { $status = 'WARN'; $fix = 'Spend is close to the budget: check the top movers.' }
    elseif ($notifications -eq 0) { $status = 'WARN'; $fix = 'Add a notification (for example at 80% actual and 100% forecast) so someone is told.' }
    [pscustomobject]@{ Scope = $Scope; Budget = $Budget.Name; Amount = $Budget.Amount; TimeGrain = $Budget.TimeGrain; Spent = $spent; Percent = $percent; Notifications = $notifications; Status = $status; Fix = $fix }
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }
$subscriptionScope = "subscription $($context.Subscription.Name)"

$rows = [System.Collections.Generic.List[object]]::new()
try {
    $budgets = @(Get-AzConsumptionBudget)
    foreach ($b in $budgets) { $rows.Add((ConvertTo-BudgetRow -Budget $b -Scope $subscriptionScope -WarnAt $WarnPercent)) }
    if ($budgets.Count -eq 0) {
        $rows.Add([pscustomobject]@{ Scope = $subscriptionScope; Budget = ''; Amount = $null; TimeGrain = ''; Spent = $null; Percent = $null; Notifications = 0; Status = 'WARN'; Fix = 'Create a monthly budget with email alerts in Cost Management > Budgets.' })
    }
} catch {
    $rows.Add([pscustomobject]@{ Scope = $subscriptionScope; Budget = ''; Amount = $null; TimeGrain = ''; Spent = $null; Percent = $null; Notifications = $null; Status = 'UNKNOWN'; Fix = "Could not read budgets: $($_.Exception.Message)" })
}

if ($IncludeResourceGroups) {
    foreach ($group in @(Get-AzResourceGroup)) {
        try {
            foreach ($b in @(Get-AzConsumptionBudget -ResourceGroupName $group.ResourceGroupName)) { $rows.Add((ConvertTo-BudgetRow -Budget $b -Scope "resource group $($group.ResourceGroupName)" -WarnAt $WarnPercent)) }
        } catch {
            Write-Verbose "No budgets read for $($group.ResourceGroupName): $($_.Exception.Message)"
        }
    }
}

$result = $rows.ToArray()
Export-Report -Rows $result -Title "Azure budget coverage: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$result
