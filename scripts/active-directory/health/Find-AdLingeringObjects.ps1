<#
.SYNOPSIS
    Looks for signs of lingering objects: strict replication consistency settings and the
    Directory Service events that report lingering objects or a DC past the tombstone lifetime.

.DESCRIPTION
    Read-only. Lingering objects are deleted objects that survive on a DC that was offline longer
    than the tombstone lifetime. For each DC this script reports:
      - "Strict Replication Consistency" (HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters):
        1 = strict (OK), 0 = loose (WARN: lingering objects can be reintroduced);
      - Directory Service events in the last -Days days:
          1988 lingering object blocked (strict mode)              CRITICAL
          1388 lingering object re-created (loose mode)            CRITICAL
          2042 too long since this DC last replicated (past TSL)   CRITICAL
    It does not remove anything. The Fix column gives the read-only repadmin advisory-mode command
    to list the objects before you decide how to clean them up.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Days
    How far back to read the Directory Service log. Default 30.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Find-AdLingeringObjects.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: local administrator on the DCs (registry over CIM) and Event Log Readers.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 365)]
    [int]$Days = 30,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$area = 'Health'
$eventText = @{
    1988 = 'lingering object blocked (strict mode)'
    1388 = 'lingering object re-created (loose mode)'
    2042 = 'too long since last replication (past tombstone lifetime)'
}

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $strict = Get-AdRegistryValue -ComputerName $dc -Key 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -Name 'Strict Replication Consistency'
        if ($strict -eq 1) { Write-AdFinding -Area $area -Check 'Strict replication consistency' -Target $dc -Status 'OK' -Detail '1' }
        else {
            Write-AdFinding -Area $area -Check 'Strict replication consistency' -Target $dc -Status 'WARN' -Detail $(if ($null -eq $strict) { 'not set (loose on forests upgraded from Windows 2000/2003)' } else { "$strict" }) -Fix 'Check for lingering objects first, then enable strict mode: repadmin /regkey <dc> +strict.'
        }
    }
    catch { Write-AdFinding -Area $area -Check 'Strict replication consistency' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $events = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'Directory Service'; Id = 1988, 1388, 2042; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 200)
        if ($events.Count -eq 0) {
            Write-AdFinding -Area $area -Check 'Lingering object events' -Target $dc -Status 'OK' -Detail "No 1988, 1388 or 2042 in $Days days."
        }
        foreach ($group in ($events | Group-Object Id)) {
            $id = [int]$group.Name
            Write-AdFinding -Area $area -Check "Event $id" -Target $dc -Status 'CRITICAL' -Detail "$($group.Count) x $($eventText[$id]); latest $(@($group.Group)[0].TimeCreated)" -Fix "List the objects without deleting: repadmin /removelingeringobjects $dc <reference DC GUID> <partition DN> /advisory_mode, then follow Microsoft's lingering object guidance."
        }
    }
    catch { Write-AdFinding -Area $area -Check 'Lingering object events' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'Lingering object signs' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
