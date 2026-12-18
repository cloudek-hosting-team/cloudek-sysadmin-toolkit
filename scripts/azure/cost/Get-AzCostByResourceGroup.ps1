<#
.SYNOPSIS
    Shows cost by resource group for this month so far, compared with the same days last month,
    and highlights the biggest movers.

.DESCRIPTION
    Read-only. Runs two Cost Management queries (Invoke-AzCostManagementQuery, a read-only POST)
    for the current subscription: month-to-date, and the same number of days in the previous month.
    Costs are actual pre-tax cost in the billing currency.

    Verdicts:
      OK        change below -WarnPercent, or below -MinimumChange in currency
      WARN      cost grew by -WarnPercent or more (and by at least -MinimumChange)
      CRITICAL  cost grew by -CriticalPercent or more, or a new resource group costs at least
                -MinimumChange

.PARAMETER WarnPercent
    Default 25.

.PARAMETER CriticalPercent
    Default 100.

.PARAMETER MinimumChange
    Ignore changes smaller than this amount in the billing currency. Default 10.

.PARAMETER Top
    Return only the N largest movers (by absolute change). Default: all resource groups.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzCostByResourceGroup.ps1 -Top 10 | Format-Table ResourceGroup, PreviousPeriod, CurrentPeriod, Change, ChangePercent, Status

.NOTES
    Minimum role: Cost Management Reader (or Reader) on the subscription. Cost data for EA and MCA
    accounts can also need the billing administrator to allow subscription owners to view charges.
    Modules: Az.Accounts, Az.CostManagement. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: Invoke-AzCostManagementQuery parameters checked against the installed module; the
    grouping dimension ResourceGroup and the aggregation column PreTaxCost follow the Cost
    Management Query REST examples. Column positions are found by name at run time. Cost data lags
    by 8 to 24 hours, and the API is rate-limited: wait and retry on HTTP 429.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 10000)]
    [int]$WarnPercent = 25,
    [ValidateRange(1, 100000)]
    [int]$CriticalPercent = 100,
    [ValidateRange(0, 1000000)]
    [double]$MinimumChange = 10,
    [ValidateRange(1, 10000)]
    [int]$Top,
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

function Get-CostByGroup {
    # Returns a hashtable: resource group (lower case) -> @{ Name; Cost; Currency }.
    param([string]$Scope, [datetime]$From, [datetime]$To)
    $result = Invoke-AzCostManagementQuery -Scope $Scope -Type ActualCost -Timeframe Custom -TimePeriodFrom $From -TimePeriodTo $To `
        -DatasetGranularity None -DatasetAggregation @{ totalCost = @{ name = 'PreTaxCost'; function = 'Sum' } } `
        -DatasetGrouping @(@{ Type = 'Dimension'; Name = 'ResourceGroup' })
    $names = @($result.Column | ForEach-Object { $_.Name })
    $costIndex = [array]::FindIndex([string[]]$names, [Predicate[string]] { param($n) $n -in 'PreTaxCost', 'Cost', 'totalCost' })
    $groupIndex = [array]::FindIndex([string[]]$names, [Predicate[string]] { param($n) $n -like 'ResourceGroup*' })
    $currencyIndex = [array]::IndexOf([string[]]$names, 'Currency')
    if ($costIndex -lt 0 -or $groupIndex -lt 0) { throw "Unexpected columns in the cost result: $($names -join ', ')" }
    if ($result.NextLink) { Write-Warning 'The cost result has more pages than this script reads; totals for small resource groups may be missing.' }
    $map = @{}
    foreach ($row in @($result.Row)) {
        $name = if ([string]$row[$groupIndex]) { [string]$row[$groupIndex] } else { '(no resource group)' }
        $key = $name.ToLowerInvariant()
        if (-not $map.ContainsKey($key)) { $map[$key] = @{ Name = $name; Cost = 0.0; Currency = '' } }
        $map[$key].Cost += [double]$row[$costIndex]
        if ($currencyIndex -ge 0) { $map[$key].Currency = [string]$row[$currencyIndex] }
    }
    $map
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }
$scope = "/subscriptions/$($context.Subscription.Id)"

$today = (Get-Date).Date
$currentStart = Get-Date -Year $today.Year -Month $today.Month -Day 1
$previousStart = $currentStart.AddMonths(-1)
$daysSoFar = [int]($today - $currentStart).TotalDays
$previousEnd = $previousStart.AddDays($daysSoFar)
if ($previousEnd -ge $currentStart) { $previousEnd = $currentStart.AddDays(-1) }

$current = Get-CostByGroup -Scope $scope -From $currentStart -To $today
$previous = Get-CostByGroup -Scope $scope -From $previousStart -To $previousEnd

$rows = foreach ($key in @(@($current.Keys) + @($previous.Keys) | Sort-Object -Unique)) {
    $now = if ($current.ContainsKey($key)) { $current[$key].Cost } else { 0.0 }
    $before = if ($previous.ContainsKey($key)) { $previous[$key].Cost } else { 0.0 }
    $name = if ($current.ContainsKey($key)) { $current[$key].Name } else { $previous[$key].Name }
    $currency = if ($current.ContainsKey($key)) { $current[$key].Currency } else { $previous[$key].Currency }
    $change = $now - $before
    $percent = if ($before -gt 0) { [math]::Round(100 * $change / $before, 1) } else { $null }
    $status = 'OK'
    if ($change -ge $MinimumChange) {
        if ($null -eq $percent -or $percent -ge $CriticalPercent) { $status = 'CRITICAL' }
        elseif ($percent -ge $WarnPercent) { $status = 'WARN' }
    }
    [pscustomobject]@{
        ResourceGroup  = $name
        Currency       = $currency
        PreviousPeriod = [math]::Round($before, 2)
        CurrentPeriod  = [math]::Round($now, 2)
        Change         = [math]::Round($change, 2)
        ChangePercent  = $percent
        Status         = $status
        Fix            = if ($status -eq 'OK') { '' } else { 'Open Cost analysis for this resource group, group by resource and meter, and look for new or resized resources.' }
    }
}
$rows = @($rows | Sort-Object { [math]::Abs($_.Change) } -Descending)
if ($Top) { $rows = @($rows | Select-Object -First $Top) }
Write-Verbose ("Compared {0:yyyy-MM-dd}..{1:yyyy-MM-dd} with {2:yyyy-MM-dd}..{3:yyyy-MM-dd}" -f $currentStart, $today, $previousStart, $previousEnd)
Export-Report -Rows $rows -Title "Azure cost by resource group: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
