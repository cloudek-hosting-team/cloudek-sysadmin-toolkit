<#
.SYNOPSIS
    Checks every storage account for anonymous blob access, shared key access, TLS version, HTTPS-only
    and network exposure.

.DESCRIPTION
    Read-only. Uses Azure Resource Graph to read storage account properties across subscriptions.
    Each account gets one row listing all its findings.

    Verdicts:
      OK        no findings
      WARN      shared key (account key / SAS) access allowed, or the network firewall allows all
                networks
      CRITICAL  anonymous blob access allowed, minimum TLS below 1.2, or HTTP (not HTTPS-only) allowed

.PARAMETER SubscriptionId
    Subscriptions to query. Default: the subscriptions your current Az context can see.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzStorageSecurityReport.ps1 | Where-Object Status -ne 'OK' | Format-Table Name, Findings, Status

.NOTES
    Minimum role: Reader on each subscription. No storage keys are read.
    Modules: Az.Accounts, Az.ResourceGraph. Sign in first with Connect-AzAccount.
    Verified: uses the ARM properties allowBlobPublicAccess, allowSharedKeyAccess, minimumTlsVersion,
    supportsHttpsTrafficOnly, publicNetworkAccess and networkAcls.defaultAction from the Storage
    Accounts REST API. When allowBlobPublicAccess or allowSharedKeyAccess is not returned, the Azure
    default applies (shared key allowed; anonymous access depends on the account's creation date and
    is reported as "not set"). Disabling shared key can break apps that use account keys or SAS.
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

$query = "resources | where type =~ 'microsoft.storage/storageaccounts' | project subscriptionId, resourceGroup, name, kind, id, publicBlob = tostring(properties.allowBlobPublicAccess), sharedKey = tostring(properties.allowSharedKeyAccess), tls = tostring(properties.minimumTlsVersion), httpsOnly = tostring(properties.supportsHttpsTrafficOnly), publicNetwork = tostring(properties.publicNetworkAccess), defaultAction = tostring(properties.networkAcls.defaultAction)"

$rows = foreach ($s in @(Invoke-GraphQuery -Query $query -Subscription $SubscriptionId)) {
    $critical = [System.Collections.Generic.List[string]]::new()
    $warn = [System.Collections.Generic.List[string]]::new()
    $fixes = [System.Collections.Generic.List[string]]::new()

    if ($s.publicBlob -eq 'true') { $critical.Add('anonymous blob access allowed'); $fixes.Add('Set "Allow Blob anonymous access" to Disabled (check no public website depends on it).') }
    if ($s.tls -and $s.tls -notin 'TLS1_2', 'TLS1_3') { $critical.Add("minimum TLS $($s.tls)"); $fixes.Add('Set minimum TLS version to 1.2.') }
    if (-not $s.tls) { $warn.Add('minimum TLS not returned') }
    if ($s.httpsOnly -eq 'false') { $critical.Add('HTTP allowed'); $fixes.Add('Turn on "Secure transfer required".') }
    if ($s.sharedKey -ne 'false') { $warn.Add('shared key access allowed'); $fixes.Add('Move apps to Microsoft Entra authentication, then disable shared key access.') }
    $networkOpen = $s.publicNetwork -ne 'Disabled' -and $s.defaultAction -ne 'Deny'
    if ($networkOpen) { $warn.Add('reachable from all networks'); $fixes.Add('Set the firewall to "Enabled from selected networks" or use private endpoints.') }

    [pscustomobject]@{
        SubscriptionId      = $s.subscriptionId
        ResourceGroup       = $s.resourceGroup
        Name                = $s.name
        Kind                = $s.kind
        AnonymousBlobAccess = if ($s.publicBlob) { $s.publicBlob } else { 'not set' }
        SharedKeyAccess     = if ($s.sharedKey) { $s.sharedKey } else { 'not set (allowed)' }
        MinimumTls          = $s.tls
        HttpsOnly           = $s.httpsOnly
        PublicNetwork       = if ($s.publicNetwork) { $s.publicNetwork } else { 'not set (enabled)' }
        FirewallDefault     = $s.defaultAction
        Findings            = (@($critical) + @($warn)) -join '; '
        Status              = if ($critical.Count) { 'CRITICAL' } elseif ($warn.Count) { 'WARN' } else { 'OK' }
        Fix                 = $fixes -join ' '
        ResourceId          = $s.id
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title 'Azure storage account security' -Csv $CsvPath -Html $HtmlReport
$rows
