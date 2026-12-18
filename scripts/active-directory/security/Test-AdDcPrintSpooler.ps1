<#
.SYNOPSIS
    Checks whether the Print Spooler service is running on domain controllers.

.DESCRIPTION
    Read-only. Any authenticated user can connect to a DC's spooler and make the DC authenticate
    to another machine, exposing the DC computer account. Spooler flaws such as PrintNightmare
    (CVE-2021-34527) also ran with SYSTEM rights. Microsoft Defender for Identity and Microsoft's
    DC hardening guidance recommend disabling the spooler on DCs.
    Verdicts: CRITICAL when running, WARN when stopped but not disabled, OK when disabled.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdDcPrintSpooler.ps1

.NOTES
    Minimum rights: remote CIM read access on the DCs.
    Trade-off: the DC's spooler also prunes stale printer objects from AD; prune them some other
    way once it is disabled.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$fix = 'Disable the Print Spooler on DCs with a GPO linked to the Domain Controllers OU (System Services > Print Spooler > Disabled).'
$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $service = Get-AdServiceState -ComputerName $dc -Name 'Spooler' | Select-Object -First 1
        if (-not $service) { Write-AdFinding -Area 'Security' -Check 'Print Spooler on DC' -Target $dc -Status 'OK' -Detail 'Not installed.'; continue }
        $status = if ($service.State -eq 'Running') { 'CRITICAL' } elseif ($service.StartMode -ne 'Disabled') { 'WARN' } else { 'OK' }
        Write-AdFinding -Area 'Security' -Check 'Print Spooler on DC' -Target $dc -Status $status -Detail "$($service.State), start mode $($service.StartMode)" -Fix $(if ($status -ne 'OK') { $fix } else { '' })
    }
    catch { Write-AdFinding -Area 'Security' -Check 'Print Spooler on DC' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'Print Spooler on domain controllers' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
