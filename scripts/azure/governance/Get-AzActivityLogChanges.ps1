<#
.SYNOPSIS
    Lists recent high-impact changes from the Activity Log: deletions, role assignments, and removed
    locks, policies or diagnostic settings.

.DESCRIPTION
    Read-only. Reads the subscription Activity Log with Get-AzActivityLog and keeps only successful
    operations that matter in a review or an incident: anything deleted, and any change to access or
    to the guard rails (locks, policy assignments, diagnostic settings, NSG rules).

    Verdicts:
      WARN      deletion, role assignment change or NSG rule change
      CRITICAL  a lock, policy assignment or diagnostic setting was deleted (a guard rail removed)

.PARAMETER Days
    How far back to look. The Activity Log keeps 90 days. Default 7.

.PARAMETER MaxRecord
    Maximum number of events to read before filtering. Default 5000.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzActivityLogChanges.ps1 -Days 30 | Format-Table Time, Caller, Operation, Resource, Status

.NOTES
    Minimum role: Reader on the subscription (Monitoring Reader also works).
    Modules: Az.Accounts, Az.Monitor. Run Connect-AzAccount and pick the subscription with Set-AzContext
    before running.
    Verified: Get-AzActivityLog -StartTime/-EndTime/-MaxRecord and the event properties Caller,
    OperationName, Status, ResourceId and EventTimestamp checked against the installed module. Some
    properties are plain strings in newer Az.Monitor versions and LocalizableString objects in older
    ones; both are handled.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 90)]
    [int]$Days = 7,
    [ValidateRange(1, 100000)]
    [int]$MaxRecord = 5000,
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

function Get-Text {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -isnot [string] -and $Value.PSObject.Properties['Value']) { return [string]$Value.Value }
    return [string]$Value
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$guardRails = 'Microsoft.Authorization/locks/delete', 'Microsoft.Authorization/policyAssignments/delete', 'Microsoft.Insights/diagnosticSettings/delete'
$watched = 'Microsoft.Authorization/roleAssignments/write', 'Microsoft.Authorization/roleAssignments/delete', 'Microsoft.Network/networkSecurityGroups/securityRules/write'

$end = Get-Date
$events = @(Get-AzActivityLog -StartTime $end.AddDays(-$Days) -EndTime $end -MaxRecord $MaxRecord)
if ($events.Count -ge $MaxRecord) { Write-Warning "Read the maximum of $MaxRecord events; older changes in the window were not checked. Raise -MaxRecord or lower -Days." }

$rows = @(
    foreach ($e in $events) {
        $operation = Get-Text $e.OperationName
        if ((Get-Text $e.Status) -ne 'Succeeded') { continue }
        $isGuardRail = $guardRails -contains $operation
        if (-not ($isGuardRail -or $watched -contains $operation -or $operation -like '*/delete')) { continue }
        [pscustomobject]@{
            Time      = $e.EventTimestamp
            Caller    = $e.Caller
            Operation = $operation
            Resource  = $e.ResourceId
            Status    = if ($isGuardRail) { 'CRITICAL' } else { 'WARN' }
            Fix       = if ($isGuardRail) { 'A protection was removed: confirm with the caller that it was planned, and put it back if not.' } else { 'Confirm the change was planned (change ticket). Unexpected deletions or new Owner assignments can mean a compromised account.' }
            CorrelationId = $e.CorrelationId
        }
    }
)
Export-Report -Rows $rows -Title "Azure Activity Log changes, last $Days days: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
