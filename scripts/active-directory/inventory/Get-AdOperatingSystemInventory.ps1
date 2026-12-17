<#
.SYNOPSIS
    Counts enabled computer accounts by operating system and flags versions that are out of
    support or close to it.

.DESCRIPTION
    Read-only. Groups enabled computers by the operatingSystem attribute (as written by each
    computer when it last updated its account) and adds Microsoft's end of extended support date.
    Status: CRITICAL past end of support, WARN within 365 days, OK, INFO for Windows 11 (support
    depends on the feature update), UNKNOWN for non-Windows or unrecognised values.
    -Detailed adds one row per computer instead of the summary.

.PARAMETER Detailed
    Output each computer instead of counts.

.PARAMETER ActiveDays
    Only count computers that logged on in this many days (0 = all enabled). Default 90.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdOperatingSystemInventory.ps1

.EXAMPLE
    .\Get-AdOperatingSystemInventory.ps1 -Detailed | Where-Object Status -eq 'CRITICAL'

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Windows 10 dates apply to most editions; LTSC editions have later dates. Confirm on
    https://learn.microsoft.com/lifecycle/. For a live OS check use windows-server/Get-ServerEndOfSupport.ps1.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$Detailed,
    [ValidateRange(0, 3650)]
    [int]$ActiveDays = 90,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties OperatingSystem, OperatingSystemVersion, LastLogonTimestamp @splat)
if ($ActiveDays -gt 0) {
    $cutoff = (Get-Date).AddDays(-$ActiveDays)
    $computers = @($computers | Where-Object { $last = ConvertFrom-AdFileTime (Get-AdValue $_ 'LastLogonTimestamp'); $last -and $last -ge $cutoff })
}

$fixFor = @{ CRITICAL = 'Out of support: upgrade, replace or isolate.'; WARN = 'Support ends within a year: plan the upgrade.' }
if ($Detailed) {
    $results = foreach ($computer in $computers) {
        $life = Get-AdOsLifecycle -OperatingSystem "$(Get-AdValue $computer 'OperatingSystem')"
        [pscustomobject]@{
            Name            = $computer.Name
            OperatingSystem = "$(Get-AdValue $computer 'OperatingSystem')"
            Version         = "$(Get-AdValue $computer 'OperatingSystemVersion')"
            SupportEnds     = $life.SupportEnds
            Status          = $life.Status
            Fix             = $(if ($fixFor.ContainsKey($life.Status)) { $fixFor[$life.Status] } else { '' })
        }
    }
}
else {
    $results = foreach ($group in ($computers | Group-Object { "$(Get-AdValue $_ 'OperatingSystem')" } | Sort-Object Count -Descending)) {
        $life = Get-AdOsLifecycle -OperatingSystem $group.Name
        [pscustomobject]@{
            OperatingSystem = $(if ($group.Name) { $group.Name } else { '(not recorded)' })
            Computers       = $group.Count
            SupportEnds     = $life.SupportEnds
            Status          = $life.Status
            Fix             = $(if ($fixFor.ContainsKey($life.Status)) { $fixFor[$life.Status] } else { '' })
        }
    }
}

Export-AdReport -InputObject $results -Title 'Operating system inventory' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
