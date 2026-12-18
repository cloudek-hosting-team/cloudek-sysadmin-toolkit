<#
.SYNOPSIS
    Finds resources you are probably paying for but not using: unattached disks, unused public IPs,
    detached network interfaces, old snapshots and empty App Service plans.

.DESCRIPTION
    Read-only. Uses Azure Resource Graph. Nothing is deleted. Every row is a candidate to review,
    not proof that the resource is unused: a disk may be kept on purpose after a migration, and a
    snapshot may be the only copy of something.

    Verdicts:
      WARN      candidate for clean-up
      CRITICAL  unattached disk whose ownership last changed more than -StaleDays ago

.PARAMETER SubscriptionId
    Subscriptions to query. Default: the subscriptions your current Az context can see.

.PARAMETER SnapshotAgeDays
    Report snapshots older than this many days. Default 90.

.PARAMETER StaleDays
    An unattached disk is CRITICAL when it has not been attached for this many days. Default 60.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzOrphanedResources.ps1 | Sort-Object Category | Format-Table Category, Name, ResourceGroup, Detail, Status

.EXAMPLE
    .\Get-AzOrphanedResources.ps1 -SnapshotAgeDays 30 -HtmlReport .\orphaned.html

.NOTES
    Minimum role: Reader on each subscription.
    Modules: Az.Accounts, Az.ResourceGraph. Sign in first with Connect-AzAccount.
    Verified: disk properties.diskState 'Unattached' and properties.LastOwnershipUpdateTime are in the
    Disks REST API reference. The public IP, NIC and App Service plan filters use ARM property names
    (ipConfiguration, natGateway, virtualMachine, privateEndpoint, numberOfSites) that were not
    re-checked against a live subscription.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [ValidateRange(1, 3650)]
    [int]$SnapshotAgeDays = 90,
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 60,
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

$checks = @(
    @{
        Category = 'Unattached disk'
        Fix      = 'Confirm nobody needs it, take a snapshot if unsure, then delete the disk. Unattached disks are billed in full.'
        Query    = "resources | where type =~ 'microsoft.compute/disks' | where tostring(properties.diskState) =~ 'Unattached' | project subscriptionId, resourceGroup, name, location, id, detail = strcat(tostring(sku.name), ' ', tostring(properties.diskSizeGB), ' GB'), changed = todatetime(properties.LastOwnershipUpdateTime), created = todatetime(properties.timeCreated)"
    }
    @{
        Category = 'Unused public IP'
        Fix      = 'Delete it if no DNS record or firewall rule depends on the address. Standard public IPs are billed while unused.'
        Query    = "resources | where type =~ 'microsoft.network/publicipaddresses' | where isnull(properties.ipConfiguration) and isnull(properties.natGateway) | project subscriptionId, resourceGroup, name, location, id, detail = strcat(tostring(sku.name), ' ', tostring(properties.ipAddress)), changed = datetime(null), created = datetime(null)"
    }
    @{
        Category = 'Detached network interface'
        Fix      = 'Delete it if it is not reserved for a VM rebuild. It keeps a private IP and clutters the network.'
        Query    = "resources | where type =~ 'microsoft.network/networkinterfaces' | where isnull(properties.virtualMachine) and isnull(properties.privateEndpoint) and isnull(properties.privateLinkService) | project subscriptionId, resourceGroup, name, location, id, detail = tostring(properties.ipConfigurations[0].properties.privateIPAddress), changed = datetime(null), created = datetime(null)"
    }
    @{
        Category = 'Old snapshot'
        Fix      = 'Check it is not the only copy of something, then delete it or move long-term copies to a backup vault.'
        Query    = "resources | where type =~ 'microsoft.compute/snapshots' | extend created = todatetime(properties.timeCreated) | where created < ago($($SnapshotAgeDays)d) | project subscriptionId, resourceGroup, name, location, id, detail = strcat(tostring(properties.diskSizeGB), ' GB'), changed = datetime(null), created"
    }
    @{
        Category = 'Empty App Service plan'
        Fix      = 'Delete the plan or scale it to Free if nothing will be deployed to it. Paid plans are billed with no apps.'
        Query    = "resources | where type =~ 'microsoft.web/serverfarms' | where toint(properties.numberOfSites) == 0 | project subscriptionId, resourceGroup, name, location, id, detail = strcat(tostring(sku.tier), ' ', tostring(sku.name)), changed = datetime(null), created = datetime(null)"
    }
)

$now = (Get-Date).ToUniversalTime()
$rows = foreach ($check in $checks) {
    try {
        $found = @(Invoke-GraphQuery -Query $check.Query -Subscription $SubscriptionId)
    } catch {
        [pscustomobject]@{ Category = $check.Category; SubscriptionId = ''; ResourceGroup = ''; Name = ''; Location = ''; Detail = "Query failed: $($_.Exception.Message)"; IdleDays = $null; Status = 'UNKNOWN'; Fix = 'Check Reader access and that Az.ResourceGraph is installed.'; ResourceId = '' }
        continue
    }
    foreach ($r in $found) {
        $idleDays = $null
        $since = if ($r.changed) { $r.changed } else { $r.created }
        if ($since) { $idleDays = [int][math]::Floor(($now - ([datetime]$since).ToUniversalTime()).TotalDays) }
        $status = 'WARN'
        if ($check.Category -eq 'Unattached disk' -and $null -ne $idleDays -and $idleDays -ge $StaleDays) { $status = 'CRITICAL' }
        [pscustomobject]@{
            Category       = $check.Category
            SubscriptionId = $r.subscriptionId
            ResourceGroup  = $r.resourceGroup
            Name           = $r.name
            Location       = $r.location
            Detail         = $r.detail
            IdleDays       = $idleDays
            Status         = $status
            Fix            = $check.Fix
            ResourceId     = $r.id
        }
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title 'Azure orphaned resources' -Csv $CsvPath -Html $HtmlReport
$rows
