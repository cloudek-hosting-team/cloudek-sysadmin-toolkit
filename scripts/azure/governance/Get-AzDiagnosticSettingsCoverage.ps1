<#
.SYNOPSIS
    Checks that the Activity Log and key resources send their logs somewhere you keep them.

.DESCRIPTION
    Read-only. Reads diagnostic settings for the current subscription (Activity Log export) and for
    each resource of the chosen types. Without diagnostic settings, Azure keeps the Activity Log for
    90 days and most resource logs not at all, so an investigation often finds nothing to read.

    Verdicts:
      OK        at least one diagnostic setting sends enabled logs to a workspace, storage account,
                event hub or partner solution
      WARN      no diagnostic setting, or settings with no enabled log category
      CRITICAL  no Activity Log export, or a Key Vault with no diagnostic setting (secret access is
                then not audited)
      UNKNOWN   the setting could not be read

.PARAMETER ResourceType
    Resource types to check. Default: Key Vaults, network security groups, Azure Firewalls,
    application gateways, SQL databases, App Service apps and Recovery Services vaults.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzDiagnosticSettingsCoverage.ps1 | Where-Object Status -ne 'OK' | Format-Table Type, Name, Status

.NOTES
    Minimum role: Reader on the subscription (Microsoft.Insights/diagnosticSettings/read is part of Reader).
    Modules: Az.Accounts, Az.Resources, Az.Monitor (version 5 or later). Run Connect-AzAccount and pick
    the subscription with Set-AzContext before running.
    Verified: Get-AzDiagnosticSetting -ResourceId and Get-AzSubscriptionDiagnosticSetting exist in
    Az.Monitor; WorkspaceId, StorageAccountId, EventHubAuthorizationRuleId, MarketplacePartnerId and
    Log[].Enabled checked against the installed module.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[A-Za-z0-9.]+/[A-Za-z0-9./]+$')]
    [string[]]$ResourceType = @(
        'Microsoft.KeyVault/vaults',
        'Microsoft.Network/networkSecurityGroups',
        'Microsoft.Network/azureFirewalls',
        'Microsoft.Network/applicationGateways',
        'Microsoft.Sql/servers/databases',
        'Microsoft.Web/sites',
        'Microsoft.RecoveryServices/vaults'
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

function Get-Coverage {
    # Returns destinations and enabled log count for a set of diagnostic settings.
    param([object[]]$Setting)
    $destinations = [System.Collections.Generic.List[string]]::new()
    $enabledLogs = 0
    foreach ($s in @($Setting | Where-Object { $_ })) {
        foreach ($pair in @(@('WorkspaceId', 'Log Analytics'), @('StorageAccountId', 'Storage'), @('EventHubAuthorizationRuleId', 'Event Hub'), @('MarketplacePartnerId', 'Partner'))) {
            if ($s.PSObject.Properties[$pair[0]] -and $s.($pair[0]) -and -not $destinations.Contains($pair[1])) { $destinations.Add($pair[1]) }
        }
        if ($s.PSObject.Properties['Log']) { $enabledLogs += @($s.Log | Where-Object { $_ -and $_.Enabled }).Count }
    }
    [pscustomobject]@{ Count = @($Setting | Where-Object { $_ }).Count; Destinations = $destinations -join ', '; EnabledLogs = $enabledLogs }
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$rows = [System.Collections.Generic.List[object]]::new()

try {
    $c = Get-Coverage -Setting @(Get-AzSubscriptionDiagnosticSetting -SubscriptionId $context.Subscription.Id)
    $ok = $c.Count -gt 0 -and $c.EnabledLogs -gt 0 -and $c.Destinations
    $rows.Add([pscustomobject]@{ Type = 'Activity Log (subscription)'; Name = $context.Subscription.Name; Settings = $c.Count; Destinations = $c.Destinations; EnabledLogs = $c.EnabledLogs
            Status = if ($ok) { 'OK' } else { 'CRITICAL' }
            Fix = if ($ok) { '' } else { 'Export the Activity Log to a Log Analytics workspace (Monitor > Activity log > Export Activity Logs) so changes are kept beyond 90 days.' }
            ResourceId = "/subscriptions/$($context.Subscription.Id)" })
} catch {
    $rows.Add([pscustomobject]@{ Type = 'Activity Log (subscription)'; Name = $context.Subscription.Name; Settings = $null; Destinations = ''; EnabledLogs = $null; Status = 'UNKNOWN'; Fix = "Could not read: $($_.Exception.Message)"; ResourceId = "/subscriptions/$($context.Subscription.Id)" })
}

foreach ($type in $ResourceType) {
    foreach ($resource in @(Get-AzResource -ResourceType $type)) {
        try {
            $c = Get-Coverage -Setting @(Get-AzDiagnosticSetting -ResourceId $resource.ResourceId)
        } catch {
            $rows.Add([pscustomobject]@{ Type = $type; Name = $resource.Name; Settings = $null; Destinations = ''; EnabledLogs = $null; Status = 'UNKNOWN'; Fix = "Could not read: $($_.Exception.Message)"; ResourceId = $resource.ResourceId })
            continue
        }
        $status = 'OK'; $fix = ''
        if ($c.Count -eq 0) {
            $status = if ($type -eq 'Microsoft.KeyVault/vaults') { 'CRITICAL' } else { 'WARN' }
            $fix = 'Add a diagnostic setting that sends the audit or allLogs category group to your Log Analytics workspace; assign the built-in "Enable logging by category group" policy to keep it that way.'
        } elseif ($c.EnabledLogs -eq 0) {
            $status = 'WARN'
            $fix = 'A diagnostic setting exists but sends metrics only; enable the audit or allLogs category group.'
        }
        $rows.Add([pscustomobject]@{ Type = $type; Name = $resource.Name; Settings = $c.Count; Destinations = $c.Destinations; EnabledLogs = $c.EnabledLogs; Status = $status; Fix = $fix; ResourceId = $resource.ResourceId })
    }
}

$result = $rows.ToArray()
Export-Report -Rows $result -Title "Azure diagnostic settings coverage: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$result
