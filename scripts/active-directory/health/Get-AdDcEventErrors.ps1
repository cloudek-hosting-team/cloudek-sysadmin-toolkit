<#
.SYNOPSIS
    Summarises recent errors in the logs that matter on a domain controller.

.DESCRIPTION
    Read-only. Reads Critical and Error events from the Directory Service, DFS Replication,
    DNS Server and System logs on every DC for the last -Hours hours, groups them by log, source and
    event ID, and shows the count, the latest time and the first line of the latest message.
    Critical events are CRITICAL; errors are WARN.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Hours
    How far back to read. Default 24.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDcEventErrors.ps1 -Hours 72 -HtmlReport .\dc-errors.html

.NOTES
    Minimum rights: Event Log Readers on the DCs (local administrator also works).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 720)]
    [int]$Hours = 24,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$logs = 'Directory Service', 'DFS Replication', 'DNS Server', 'System'
$area = 'Health'

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    foreach ($log in $logs) {
        try {
            $events = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = $log; Level = 1, 2; StartTime = (Get-Date).AddHours(-$Hours) } -MaxEvents 1000)
        }
        catch {
            if ($log -eq 'DNS Server' -and $_.Exception.Message -match 'not exist|no event log') { continue }
            Write-AdFinding -Area $area -Check "Log $log" -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message
            continue
        }
        if ($events.Count -eq 0) {
            Write-AdFinding -Area $area -Check "Log $log" -Target $dc -Status 'OK' -Detail "No errors in $Hours h."
            continue
        }
        foreach ($group in ($events | Group-Object ProviderName, Id)) {
            $latest = @($group.Group | Sort-Object TimeCreated -Descending)[0]
            $critical = @($group.Group | Where-Object { $_.Level -eq 1 }).Count -gt 0
            $message = "$(Get-AdValue $latest 'Message')" -split "`r?`n" | Select-Object -First 1
            Write-AdFinding -Area $area -Check "$log event $($latest.Id)" -Target $dc -Status $(if ($critical) { 'CRITICAL' } else { 'WARN' }) -Detail ("{0} x {1}, latest {2}: {3}" -f $group.Count, $latest.ProviderName, $latest.TimeCreated, $message) -Fix "Look up event $($latest.Id) from $($latest.ProviderName) on Microsoft Learn."
        }
    }
}

Export-AdReport -InputObject $results -Title 'Domain controller event errors' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
