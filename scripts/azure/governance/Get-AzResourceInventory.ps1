<#
.SYNOPSIS
    Lists every Azure resource with its tags and flags untagged resources or missing required tags.

.DESCRIPTION
    Read-only. Uses Azure Resource Graph, so one query covers many subscriptions quickly.
    Each resource gets a verdict:
      OK       has all required tags (or has tags when no tag is required)
      WARN     no tags at all, or one or more required tags are missing

.PARAMETER SubscriptionId
    Subscriptions to query. Default: the subscriptions your current Az context can see.

.PARAMETER RequiredTag
    Tag names every resource should carry, for example Owner, Environment, CostCenter.
    Tag names are compared without regard to case, as Azure does.

.PARAMETER ResourceType
    Only list these resource types, for example Microsoft.Compute/virtualMachines.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzResourceInventory.ps1 -RequiredTag Owner, Environment | Where-Object Status -ne 'OK'

.EXAMPLE
    .\Get-AzResourceInventory.ps1 -ResourceType Microsoft.Compute/virtualMachines -CsvPath .\vm-tags.csv

.NOTES
    Minimum role: Reader on each subscription.
    Modules: Az.Accounts, Az.ResourceGraph. Sign in first with Connect-AzAccount.
    Verified: Search-AzGraph parameters checked against Az.ResourceGraph; -First allows 1-1000.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [string[]]$RequiredTag = @(),
    [ValidatePattern('^[A-Za-z0-9./-]+$')]
    [string[]]$ResourceType,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-GraphQuery {
    # Pages through Azure Resource Graph results (1,000 rows a page).
    param([string]$Query, [string[]]$Subscription)
    $arguments = @{ Query = $Query; First = 1000 }
    if ($Subscription) { $arguments.Subscription = $Subscription }
    do {
        $page = Search-AzGraph @arguments
        $token = $null
        if ($null -eq $page) { break }
        if ($page.PSObject.Properties['Data']) { $page.Data; $token = $page.SkipToken } else { $page }
        $arguments.SkipToken = $token
    } while ($token)
}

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

if (-not (Get-AzContext)) { throw 'No Azure context. Run Connect-AzAccount first.' }

$filter = ''
if ($ResourceType) {
    $filter = '| where type in~ (' + (($ResourceType | ForEach-Object { "'$_'" }) -join ', ') + ')'
}
$query = "resources $filter | project subscriptionId, resourceGroup, name, type, location, tags, id | order by subscriptionId asc, resourceGroup asc, name asc"

$rows = foreach ($r in @(Invoke-GraphQuery -Query $query -Subscription $SubscriptionId)) {
    $tagNames = @()
    $tagText = @()
    if ($r.tags) {
        foreach ($p in $r.tags.PSObject.Properties) { $tagNames += $p.Name; $tagText += "$($p.Name)=$($p.Value)" }
    }
    $missing = @($RequiredTag | Where-Object { $tagNames -notcontains $_ })
    $status = 'OK'; $fix = ''
    if ($tagNames.Count -eq 0) {
        $status = 'WARN'; $fix = 'Add owner and environment tags; enforce them with an Azure Policy "Require a tag" assignment.'
    } elseif ($missing.Count -gt 0) {
        $status = 'WARN'; $fix = 'Add the missing tags, or inherit them from the resource group with the built-in "Inherit a tag" policy.'
    }
    [pscustomobject]@{
        SubscriptionId = $r.subscriptionId
        ResourceGroup  = $r.resourceGroup
        Name           = $r.name
        Type           = $r.type
        Location       = $r.location
        Tags           = $tagText -join '; '
        MissingTags    = $missing -join ', '
        Status         = $status
        Fix            = $fix
        ResourceId     = $r.id
    }
}
$rows = @($rows)
if ($rows.Count -eq 0) { Write-Warning 'Resource Graph returned no resources: check the subscription scope and your Reader access. Nothing was checked.' }
Export-Report -Rows $rows -Title 'Azure resource inventory and tags' -Csv $CsvPath -Html $HtmlReport
$rows
