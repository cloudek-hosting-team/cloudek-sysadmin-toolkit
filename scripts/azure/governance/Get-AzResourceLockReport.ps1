<#
.SYNOPSIS
    Shows which resource groups and critical resources are protected by a delete lock.

.DESCRIPTION
    Read-only. Reads management locks with Get-AzResourceLock in the current subscription and works
    out the lock that applies to each resource group and to each critical resource (a lock on the
    subscription or the resource group also protects everything below it).

    Verdicts:
      OK        a CanNotDelete or ReadOnly lock applies
      WARN      resource group with no lock
      CRITICAL  critical resource (by -CriticalResourceType) with no lock

.PARAMETER CriticalResourceType
    Resource types that should never be deleted by accident. Default: Recovery Services vaults,
    Key Vaults, public DNS zones, virtual network gateways and ExpressRoute circuits.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzResourceLockReport.ps1 | Where-Object Status -eq 'CRITICAL'

.EXAMPLE
    .\Get-AzResourceLockReport.ps1 -CriticalResourceType Microsoft.Sql/servers, Microsoft.Storage/storageAccounts

.NOTES
    Minimum role: Reader on the subscription.
    Modules: Az.Accounts, Az.Resources. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: Get-AzResourceLock returns LockId, Name and Properties.level; the scope is taken from
    the LockId (everything before /providers/Microsoft.Authorization/locks/).
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9.]+/[A-Za-z0-9./]+$')]
    [string[]]$CriticalResourceType = @(
        'Microsoft.RecoveryServices/vaults',
        'Microsoft.KeyVault/vaults',
        'Microsoft.Network/dnszones',
        'Microsoft.Network/virtualNetworkGateways',
        'Microsoft.Network/expressRouteCircuits'
    ),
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

# Scope (lower case) -> lock description.
$locks = @{}
foreach ($lock in @(Get-AzResourceLock)) {
    $scope = ($lock.LockId -split '/providers/Microsoft\.Authorization/locks/', 2, 'IgnoreCase')[0].TrimEnd('/').ToLowerInvariant()
    $level = ''
    if ($lock.PSObject.Properties['Properties'] -and $lock.Properties -and $lock.Properties.PSObject.Properties['level']) { $level = $lock.Properties.level }
    $locks[$scope] = @($locks[$scope]) + "$($lock.Name) ($level)" | Where-Object { $_ }
}

function Find-Lock {
    param([string]$ResourceId)
    # Walk up from the resource to the subscription and return the closest lock.
    $path = $ResourceId.TrimEnd('/').ToLowerInvariant()
    while ($path) {
        if ($locks.ContainsKey($path)) { return ($locks[$path] -join ', ') + " on $path" }
        $parts = $path -split '/'
        if ($parts.Count -le 3) { break }
        $path = ($parts[0..($parts.Count - 3)]) -join '/'
    }
    return $null
}

$rows = @(
    foreach ($group in @(Get-AzResourceGroup)) {
        $found = Find-Lock -ResourceId $group.ResourceId
        [pscustomobject]@{
            Kind          = 'Resource group'
            Name          = $group.ResourceGroupName
            ResourceGroup = $group.ResourceGroupName
            Lock          = $found
            Status        = if ($found) { 'OK' } else { 'WARN' }
            Fix           = if ($found) { '' } else { 'Add a CanNotDelete lock to resource groups that hold production workloads.' }
            ResourceId    = $group.ResourceId
        }
    }
    foreach ($type in $CriticalResourceType) {
        foreach ($resource in @(Get-AzResource -ResourceType $type)) {
            $found = Find-Lock -ResourceId $resource.ResourceId
            [pscustomobject]@{
                Kind          = $type
                Name          = $resource.Name
                ResourceGroup = $resource.ResourceGroupName
                Lock          = $found
                Status        = if ($found) { 'OK' } else { 'CRITICAL' }
                Fix           = if ($found) { '' } else { 'Add a CanNotDelete lock to this resource or its resource group. Deleting it can lose backups, keys or DNS.' }
                ResourceId    = $resource.ResourceId
            }
        }
    }
)
Export-Report -Rows $rows -Title "Azure resource locks: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
