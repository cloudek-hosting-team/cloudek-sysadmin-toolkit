<#
.SYNOPSIS
    Finds virtual machines with no Azure Backup, and protected VMs whose last recovery point is old.

.DESCRIPTION
    Read-only. Uses Azure Resource Graph to join every VM with the Azure Backup protected items
    (Recovery Services vaults) that point at it.

    Verdicts:
      OK        protected, and the last recovery point is newer than -MaxAgeHours
      WARN      not protected but the VM is deallocated, or protection is configured but stopped
      CRITICAL  running VM with no protection, a protection error, or a last recovery point older than
                -MaxAgeHours (or none at all)

.PARAMETER SubscriptionId
    Subscriptions to query. Default: the subscriptions your current Az context can see.

.PARAMETER MaxAgeHours
    A recovery point older than this is a missed backup. Default 26 (a daily policy plus slack).

.PARAMETER ExcludeTag
    VMs that carry this tag name are skipped, for example a "BackupExempt" tag for scale-set
    workers or stateless build agents.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzVmBackupCoverage.ps1 | Where-Object Status -ne 'OK'

.EXAMPLE
    .\Get-AzVmBackupCoverage.ps1 -MaxAgeHours 50 -ExcludeTag BackupExempt -CsvPath .\backup-gaps.csv

.NOTES
    Minimum role: Reader on the VM subscriptions and on the subscriptions that hold the vaults.
    Modules: Az.Accounts, Az.ResourceGraph. Sign in first with Connect-AzAccount.
    Verified: protected-item fields (properties.sourceResourceId, properties.backupManagementType
    'AzureIaasVM', properties.lastRecoveryPoint, properties.currentProtectionState) follow the Azure
    Backup Resource Graph article. Backup Vaults (the newer Data Protection service) and third-party
    backup products are not seen; VMs covered only by those show as unprotected.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [ValidateRange(1, 8760)]
    [int]$MaxAgeHours = 26,
    [ValidatePattern('^[^''"]+$')]
    [string]$ExcludeTag,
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

$tagFilter = if ($ExcludeTag) { "| where isnull(tags['$ExcludeTag'])" } else { '' }
$vmQuery = "resources | where type =~ 'microsoft.compute/virtualmachines' $tagFilter | project id = tolower(id), subscriptionId, resourceGroup, name, powerState = tostring(properties.extended.instanceView.powerState.code)"
$backupQuery = "recoveryservicesresources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | where tostring(properties.backupManagementType) == 'AzureIaasVM' | project vmId = tolower(tostring(properties.sourceResourceId)), vault = tostring(split(id, '/')[8]), lastRecoveryPoint = todatetime(properties.lastRecoveryPoint), protectionState = tostring(properties.currentProtectionState)"

$protected = @{}
foreach ($b in @(Invoke-GraphQuery -Query $backupQuery -Subscription $SubscriptionId)) { if ($b.vmId) { $protected[$b.vmId] = $b } }

$now = (Get-Date).ToUniversalTime()
$rows = foreach ($vm in @(Invoke-GraphQuery -Query $vmQuery -Subscription $SubscriptionId)) {
    $running = $vm.powerState -eq 'PowerState/running'
    $b = $protected[$vm.id]
    $ageHours = $null
    $status = 'OK'; $finding = 'protected'; $fix = ''
    if (-not $b) {
        $finding = 'no Azure Backup protection'
        $status = if ($running) { 'CRITICAL' } else { 'WARN' }
        $fix = 'Enable backup (VM > Backup) with a policy that matches the recovery point objective, or tag the VM as exempt with a documented reason.'
    } else {
        if ($b.lastRecoveryPoint) { $ageHours = [int][math]::Floor(($now - ([datetime]$b.lastRecoveryPoint).ToUniversalTime()).TotalHours) }
        if ($b.protectionState -eq 'ProtectionError') {
            $status = 'CRITICAL'; $finding = 'protection error'
            $fix = 'Open the vault > Backup items > this VM to see the error; common causes are a stopped VM agent, missing outbound access or a locked resource group.'
        } elseif ($b.protectionState -like 'ProtectionStopped*') {
            $status = 'WARN'; $finding = "protection stopped ($($b.protectionState))"
            $fix = 'Resume backup if the VM is still in use; old recovery points are kept but no new ones are taken.'
        } elseif ($null -eq $ageHours -or $ageHours -gt $MaxAgeHours) {
            $status = 'CRITICAL'; $finding = if ($null -eq $ageHours) { 'no recovery point yet' } else { "last recovery point $ageHours hours ago" }
            $fix = 'Check recent backup jobs (Get-AzBackupJobFailures.ps1) and run an on-demand backup once the cause is fixed.'
        }
    }
    [pscustomobject]@{
        SubscriptionId    = $vm.subscriptionId
        ResourceGroup     = $vm.resourceGroup
        Name              = $vm.name
        PowerState        = ($vm.powerState -replace '^PowerState/', '')
        Vault             = if ($b) { $b.vault } else { '' }
        ProtectionState   = if ($b) { $b.protectionState } else { '' }
        LastRecoveryPoint = if ($b) { $b.lastRecoveryPoint } else { $null }
        AgeHours          = $ageHours
        Finding           = $finding
        Status            = $status
        Fix               = $fix
        ResourceId        = $vm.id
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title 'Azure VM backup coverage' -Csv $CsvPath -Html $HtmlReport
$rows
