<#
.SYNOPSIS
    Shows compute, network and storage quotas that are close to their limit in each region.

.DESCRIPTION
    Read-only. Reads usage for the current subscription with Get-AzVMUsage, Get-AzNetworkUsage and
    Get-AzStorageUsage. A quota at its limit makes deployments, scale-outs and VM resizes fail,
    often during an incident when you need them most.

    Verdicts:
      OK        below -WarnPercent
      WARN      at or above -WarnPercent
      CRITICAL  at or above -CriticalPercent, or in use with a limit of 0
      UNKNOWN   usage for that provider and region could not be read

.PARAMETER Location
    Azure regions to check, for example westeurope, eastus.

.PARAMETER WarnPercent
    Default 75.

.PARAMETER CriticalPercent
    Default 90.

.PARAMETER IncludeUnused
    Also list quotas with nothing in use. By default only quotas in use are listed.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzQuotaUsage.ps1 -Location westeurope, northeurope | Where-Object Status -ne 'OK'

.NOTES
    Minimum role: Reader on the subscription.
    Modules: Az.Accounts, Az.Compute, Az.Network, Az.Storage. Run Connect-AzAccount and pick the
    subscription with Set-AzContext before running.
    Verified: output properties checked against the installed modules (compute: Name.LocalizedValue,
    CurrentValue, Limit; network: ResourceType, CurrentValue, Limit; storage: LocalizedName,
    CurrentValue, Limit). Quotas for other providers (for example App Service or Cosmos DB) are not
    covered; use the Quotas page in the portal for those.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9]+$')]
    [string[]]$Location,
    [ValidateRange(1, 100)]
    [int]$WarnPercent = 75,
    [ValidateRange(1, 100)]
    [int]$CriticalPercent = 90,
    [switch]$IncludeUnused,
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

function Get-UsageName {
    param($Usage)
    foreach ($property in 'LocalizedName', 'ResourceType') {
        if ($Usage.PSObject.Properties[$property] -and $Usage.$property) { return [string]$Usage.$property }
    }
    if ($Usage.PSObject.Properties['Name'] -and $Usage.Name) {
        if ($Usage.Name.PSObject.Properties['LocalizedValue']) { return [string]$Usage.Name.LocalizedValue }
        return [string]$Usage.Name
    }
    return 'unknown'
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$providers = [ordered]@{
    Compute = { param($l) Get-AzVMUsage -Location $l }
    Network = { param($l) Get-AzNetworkUsage -Location $l }
    Storage = { param($l) Get-AzStorageUsage -Location $l }
}

$rows = foreach ($region in $Location) {
    foreach ($provider in $providers.Keys) {
        try {
            $usages = @(& $providers[$provider] $region)
        } catch {
            [pscustomobject]@{ Subscription = $context.Subscription.Name; Location = $region; Provider = $provider; Quota = ''; Used = $null; Limit = $null; Percent = $null; Status = 'UNKNOWN'; Fix = "Could not read usage: $($_.Exception.Message)" }
            continue
        }
        foreach ($u in $usages) {
            $used = [double]$u.CurrentValue
            $limit = [double]$u.Limit
            if ($used -eq 0 -and -not $IncludeUnused) { continue }
            $percent = if ($limit -gt 0) { [math]::Round(100 * $used / $limit, 1) } else { $null }
            $status = 'OK'
            if (($limit -le 0 -and $used -gt 0) -or ($null -ne $percent -and $percent -ge $CriticalPercent)) { $status = 'CRITICAL' }
            elseif ($null -ne $percent -and $percent -ge $WarnPercent) { $status = 'WARN' }
            [pscustomobject]@{
                Subscription = $context.Subscription.Name
                Location     = $region
                Provider     = $provider
                Quota        = Get-UsageName -Usage $u
                Used         = $used
                Limit        = $limit
                Percent      = $percent
                Status       = $status
                Fix          = if ($status -eq 'OK') { '' } else { 'Request a quota increase (Quotas page in the portal) before the next deployment or scale-out, or clean up unused resources.' }
            }
        }
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title 'Azure quota usage' -Csv $CsvPath -Html $HtmlReport
$rows
