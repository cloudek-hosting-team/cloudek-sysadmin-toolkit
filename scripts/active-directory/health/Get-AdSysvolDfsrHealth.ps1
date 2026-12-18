<#
.SYNOPSIS
    Checks that SYSVOL is shared, ready and replicating with DFSR on every domain controller.

.DESCRIPTION
    Read-only. For each DC it checks:
      - the SYSVOL and NETLOGON shares exist;
      - Netlogon's SysvolReady registry value is 1;
      - the DFSR service is running;
      - the state of the "SYSVOL Share" replicated folder (DfsrReplicatedFolderInfo: 4 = Normal,
        5 = In error, 2 = Initial sync, 3 = Auto recovery);
      - DFS Replication events 2213 (replication paused after a dirty shutdown) and 4012
        (replication stopped because the DC was offline longer than MaxOfflineTimeInDays) in the
        last -Days days.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Days
    How far back to look for DFSR events. Default 7.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdSysvolDfsrHealth.ps1 -HtmlReport .\sysvol.html

.NOTES
    Minimum rights: local administrator on the DCs for CIM, registry and event log reads (a member
    of Domain Admins, or a delegated account with remote WMI and Event Log Readers rights).
    FRS-replicated SYSVOL is reported by Get-AdSysvolMigrationState.ps1.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 90)]
    [int]$Days = 7,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$stateNames = @{ 0 = 'Uninitialized'; 1 = 'Initialized'; 2 = 'Initial sync'; 3 = 'Auto recovery'; 4 = 'Normal'; 5 = 'In error' }
$area = 'Health'

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $shares = @(Get-CimInstance -ClassName Win32_Share -ComputerName $dc -Filter "Name='SYSVOL' OR Name='NETLOGON'" -ErrorAction Stop | ForEach-Object { $_.Name })
    }
    catch {
        Write-AdFinding -Area $area -Check 'SYSVOL' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'Cannot read the DC over CIM: check WinRM/DCOM firewall rules and your rights.'
        continue
    }
    foreach ($share in 'SYSVOL', 'NETLOGON') {
        if ($shares -contains $share) { Write-AdFinding -Area $area -Check "$share share" -Target $dc -Status 'OK' }
        else { Write-AdFinding -Area $area -Check "$share share" -Target $dc -Status 'CRITICAL' -Detail 'Share not found.' -Fix 'SYSVOL has not finished initial replication or SysvolReady is 0; check DFSR events on this DC.' }
    }

    try {
        $ready = Get-AdRegistryValue -ComputerName $dc -Key 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -Name 'SysvolReady'
        if ($ready -eq 1) { Write-AdFinding -Area $area -Check 'SysvolReady' -Target $dc -Status 'OK' -Detail '1' }
        else { Write-AdFinding -Area $area -Check 'SysvolReady' -Target $dc -Status 'CRITICAL' -Detail "$ready" -Fix 'Netlogon will not share SYSVOL until DFSR finishes initial sync; do not set the value by hand before finding why.' }
    }
    catch { Write-AdFinding -Area $area -Check 'SysvolReady' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $service = Get-AdServiceState -ComputerName $dc -Name 'DFSR' | Select-Object -First 1
        if ($service -and $service.State -eq 'Running') { Write-AdFinding -Area $area -Check 'DFSR service' -Target $dc -Status 'OK' }
        else { Write-AdFinding -Area $area -Check 'DFSR service' -Target $dc -Status 'CRITICAL' -Detail "$(Get-AdValue $service 'State')" -Fix 'Start the DFS Replication service and read the DFS Replication event log.' }
    }
    catch { Write-AdFinding -Area $area -Check 'DFSR service' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $folder = @(Get-CimInstance -Namespace 'root/microsoftdfs' -ClassName 'DfsrReplicatedFolderInfo' -ComputerName $dc -Filter "ReplicatedFolderName='SYSVOL Share'" -ErrorAction Stop) | Select-Object -First 1
        if (-not $folder) {
            Write-AdFinding -Area $area -Check 'SYSVOL DFSR state' -Target $dc -Status 'WARN' -Detail 'No DFSR replicated folder for SYSVOL.' -Fix 'SYSVOL may still use FRS: run Get-AdSysvolMigrationState.ps1.'
        }
        else {
            $state = [int]$folder.State
            $name = $stateNames[$state]
            $status = switch ($state) { 4 { 'OK' } 5 { 'CRITICAL' } default { 'WARN' } }
            Write-AdFinding -Area $area -Check 'SYSVOL DFSR state' -Target $dc -Status $status -Detail "$state ($name)" -Fix $(if ($status -ne 'OK') { 'Read the DFS Replication log. A DC stuck in error may need a non-authoritative SYSVOL resync (Microsoft article "authoritative and non-authoritative synchronization for DFSR-replicated SYSVOL").' } else { '' })
        }
    }
    catch { Write-AdFinding -Area $area -Check 'SYSVOL DFSR state' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $events = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'DFS Replication'; Id = 2213, 4012; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 20)
        if ($events.Count -eq 0) { Write-AdFinding -Area $area -Check 'DFSR stop events (2213/4012)' -Target $dc -Status 'OK' -Detail "None in $Days days." }
        else {
            $ids = ($events | ForEach-Object { $_.Id } | Sort-Object -Unique) -join ', '
            Write-AdFinding -Area $area -Check 'DFSR stop events (2213/4012)' -Target $dc -Status 'CRITICAL' -Detail "Event IDs $ids, latest $($events[0].TimeCreated)" -Fix '2213: replication paused after a dirty shutdown; resume as the event text says once the cause is known. 4012: the DC was offline too long and needs a non-authoritative SYSVOL resync.'
        }
    }
    catch { Write-AdFinding -Area $area -Check 'DFSR stop events (2213/4012)' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'SYSVOL and DFSR health' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
