<#
.SYNOPSIS
    Lists virtual machines with size, OS, power state, backup status and pending updates.

.DESCRIPTION
    Read-only. Uses Azure Resource Graph three times: VMs, Azure Backup protected items, and Azure
    Update Manager patch assessments, joined by VM resource ID.

    Verdicts:
      OK        backed up, and no critical or security updates pending (or not assessed and stopped)
      WARN      no assessment newer than -AssessmentMaxAgeDays, or other updates pending, or the VM
                is stopped but still allocated (still billed)
      CRITICAL  running VM with no Azure Backup protection, or critical/security updates pending
    A VM that is not running and has no backup is WARN.

.PARAMETER SubscriptionId
    Subscriptions to query. Default: the subscriptions your current Az context can see.

.PARAMETER AssessmentMaxAgeDays
    A patch assessment older than this is treated as missing. Default 7.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzVmInventory.ps1 | Format-Table Name, Size, OsType, PowerState, Backup, CriticalOrSecurityUpdates, Status

.NOTES
    Minimum role: Reader on each subscription (and on the subscriptions that hold the Recovery
    Services vaults).
    Modules: Az.Accounts, Az.ResourceGraph. Sign in first with Connect-AzAccount.
    Verified: backup fields (recoveryservicesresources, properties.sourceResourceId,
    properties.backupManagementType 'AzureIaasVM', properties.lastRecoveryPoint) follow the Azure
    Backup Resource Graph article; patch fields (patchassessmentresources,
    properties.availablePatchCountByClassification, properties.lastModifiedDateTime) follow the
    Update Manager query article. Not re-checked: properties.extended.instanceView.powerState.code
    and osName, which Resource Graph fills only when the VM agent reports. Backup by other products
    (for example a third-party agent) is not seen and shows as missing. Update data exists only for
    VMs that Update Manager has assessed.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string[]]$SubscriptionId,
    [ValidateRange(1, 30)]
    [int]$AssessmentMaxAgeDays = 7,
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

$vmQuery = "resources | where type =~ 'microsoft.compute/virtualmachines' | project id = tolower(id), subscriptionId, resourceGroup, name, location, size = tostring(properties.hardwareProfile.vmSize), osType = tostring(properties.storageProfile.osDisk.osType), osName = tostring(properties.extended.instanceView.osName), image = strcat(tostring(properties.storageProfile.imageReference.offer), ' ', tostring(properties.storageProfile.imageReference.sku)), powerState = tostring(properties.extended.instanceView.powerState.code)"
$backupQuery = "recoveryservicesresources | where type =~ 'microsoft.recoveryservices/vaults/backupfabrics/protectioncontainers/protecteditems' | where tostring(properties.backupManagementType) == 'AzureIaasVM' | project vmId = tolower(tostring(properties.sourceResourceId)), lastRecoveryPoint = tostring(properties.lastRecoveryPoint), protectionState = tostring(properties.currentProtectionState)"
$patchQuery = "patchassessmentresources | where type !has 'softwarepatches' | project vmId = tostring(split(tolower(id), '/patchassessmentresults/')[0]), assessed = todatetime(properties.lastModifiedDateTime), critical = toint(properties.availablePatchCountByClassification.critical), security = toint(properties.availablePatchCountByClassification.security), other = toint(properties.availablePatchCountByClassification.other), updates = toint(properties.availablePatchCountByClassification.updates)"

$backup = @{}
foreach ($b in @(Invoke-GraphQuery -Query $backupQuery -Subscription $SubscriptionId)) { if ($b.vmId) { $backup[$b.vmId] = $b } }
$patch = @{}
try {
    foreach ($p in @(Invoke-GraphQuery -Query $patchQuery -Subscription $SubscriptionId)) { if ($p.vmId) { $patch[$p.vmId] = $p } }
} catch {
    Write-Warning "Patch assessment data could not be read, so update status is unknown: $($_.Exception.Message)"
}

$now = (Get-Date).ToUniversalTime()
$rows = foreach ($vm in @(Invoke-GraphQuery -Query $vmQuery -Subscription $SubscriptionId)) {
    $power = ($vm.powerState -replace '^PowerState/', '')
    $running = $power -eq 'running'
    $issues = [System.Collections.Generic.List[string]]::new()
    $fixes = [System.Collections.Generic.List[string]]::new()
    $status = 'OK'

    $b = $backup[$vm.id]
    $backupText = 'none'
    if ($b) { $backupText = "$($b.protectionState); last point $($b.lastRecoveryPoint)" }
    else {
        $status = if ($running) { 'CRITICAL' } else { 'WARN' }
        $issues.Add('no Azure Backup')
        $fixes.Add('Enable Azure Backup (or confirm another backup product covers it).')
    }

    $p = $patch[$vm.id]
    $urgent = $null; $otherUpdates = $null; $assessed = $null
    if ($p -and $p.assessed -and ($now - ([datetime]$p.assessed).ToUniversalTime()).TotalDays -le $AssessmentMaxAgeDays) {
        $assessed = $p.assessed
        $urgent = [int]$p.critical + [int]$p.security
        $otherUpdates = [int]$p.other + [int]$p.updates
        if ($urgent -gt 0) { $status = 'CRITICAL'; $issues.Add("$urgent critical/security updates"); $fixes.Add('Install pending critical and security updates (Update Manager > One-time update or a maintenance schedule).') }
        elseif ($otherUpdates -gt 0) { if ($status -eq 'OK') { $status = 'WARN' }; $issues.Add("$otherUpdates other updates") }
    } elseif ($running) {
        if ($status -eq 'OK') { $status = 'WARN' }
        $issues.Add('no recent patch assessment')
        $fixes.Add('Turn on periodic assessment in Azure Update Manager so missing updates are visible.')
    }
    if ($power -eq 'stopped') {
        if ($status -eq 'OK') { $status = 'WARN' }
        $issues.Add('stopped but allocated (still billed)')
        $fixes.Add('Deallocate the VM (Stop in the portal) if it is not needed.')
    }

    [pscustomobject]@{
        SubscriptionId            = $vm.subscriptionId
        ResourceGroup             = $vm.resourceGroup
        Name                      = $vm.name
        Location                  = $vm.location
        Size                      = $vm.size
        OsType                    = $vm.osType
        OsName                    = if ($vm.osName) { $vm.osName } else { $vm.image }
        PowerState                = if ($power) { $power } else { 'unknown' }
        Backup                    = $backupText
        LastAssessment            = $assessed
        CriticalOrSecurityUpdates = $urgent
        OtherUpdates              = $otherUpdates
        Issues                    = $issues -join '; '
        Status                    = $status
        Fix                       = $fixes -join ' '
        ResourceId                = $vm.id
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title 'Azure VM inventory' -Csv $CsvPath -Html $HtmlReport
$rows
