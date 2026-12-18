<#
.SYNOPSIS
    Lists everything reachable from the internet: public IP addresses and PaaS services
    (storage, Key Vault, SQL, web apps, registries and others) with public network access on.

.DESCRIPTION
    Read-only. Uses Azure Resource Graph.
    Verdicts:
      OK    public network access is on but the service firewall denies by default
      WARN  a public IP is attached, or public network access is on with no default-deny firewall
    A WARN is not automatically wrong: a public website must be public. Use the list to confirm that
    every public endpoint is meant to be.

.PARAMETER SubscriptionId
    Subscriptions to query. Default: the subscriptions your current Az context can see.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzPublicEndpointInventory.ps1 | Where-Object Status -eq 'WARN' | Format-Table Kind, Name, Detail

.NOTES
    Minimum role: Reader on each subscription.
    Modules: Az.Accounts, Az.ResourceGraph. Sign in first with Connect-AzAccount.
    Verified: uses the ARM property names publicNetworkAccess and networkAcls.defaultAction, which most
    PaaS services expose. Some services name their firewall differently, so a WARN can need a manual
    check in the portal. Storage accounts created before publicNetworkAccess existed may not return
    the property at all; they are treated as public, which is the Azure default.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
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

$ipQuery = "resources | where type =~ 'microsoft.network/publicipaddresses' | project subscriptionId, resourceGroup, name, id, ip = tostring(properties.ipAddress), fqdn = tostring(properties.dnsSettings.fqdn), attachedTo = tostring(properties.ipConfiguration.id), natGateway = tostring(properties.natGateway.id)"
$paasQuery = "resources | where type !~ 'microsoft.network/publicipaddresses' | extend pna = tostring(properties.publicNetworkAccess), defaultAction = tostring(properties.networkAcls.defaultAction) | where pna =~ 'Enabled' or (type =~ 'microsoft.storage/storageaccounts' and pna == '') | project subscriptionId, resourceGroup, name, type, id, pna, defaultAction"

$rows = @(
    foreach ($ip in @(Invoke-GraphQuery -Query $ipQuery -Subscription $SubscriptionId)) {
        $owner = if ($ip.attachedTo) { ($ip.attachedTo -split '/providers/')[-1] -replace '/ipConfigurations/.*$', '' } elseif ($ip.natGateway) { 'NAT gateway' } else { 'not attached' }
        [pscustomobject]@{
            Kind           = 'Public IP'
            SubscriptionId = $ip.subscriptionId
            ResourceGroup  = $ip.resourceGroup
            Name           = $ip.name
            Detail         = (@($ip.ip, $ip.fqdn, "attached to: $owner") | Where-Object { $_ }) -join ' | '
            Status         = if ($ip.attachedTo) { 'WARN' } else { 'OK' }
            Fix            = if ($ip.attachedTo) { 'Confirm the NSG or firewall in front of it allows only the ports you intend; prefer Bastion or a private endpoint for admin access.' } else { 'Not attached: see Get-AzOrphanedResources.ps1.' }
            ResourceId     = $ip.id
        }
    }
    foreach ($p in @(Invoke-GraphQuery -Query $paasQuery -Subscription $SubscriptionId)) {
        $restricted = $p.defaultAction -eq 'Deny'
        [pscustomobject]@{
            Kind           = $p.type
            SubscriptionId = $p.subscriptionId
            ResourceGroup  = $p.resourceGroup
            Name           = $p.name
            Detail         = 'publicNetworkAccess={0}; firewall default={1}' -f $(if ($p.pna) { $p.pna } else { 'not set (public)' }), $(if ($p.defaultAction) { $p.defaultAction } else { 'not set' })
            Status         = if ($restricted) { 'OK' } else { 'WARN' }
            Fix            = if ($restricted) { '' } else { 'Turn off public network access and use a private endpoint, or set the firewall to deny by default and allow named networks only.' }
            ResourceId     = $p.id
        }
    }
)
Export-Report -Rows $rows -Title 'Azure public endpoint inventory' -Csv $CsvPath -Html $HtmlReport
$rows
