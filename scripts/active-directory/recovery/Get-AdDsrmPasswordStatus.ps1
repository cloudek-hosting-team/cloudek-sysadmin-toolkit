<#
.SYNOPSIS
    Reminds you when each DC's Directory Services Restore Mode (DSRM) password was last set, and
    checks that the DSRM account cannot be used to log on to a running DC.

.DESCRIPTION
    Read-only. The DSRM password is a local secret on each DC that you need for system state and
    authoritative restores; it is often unknown when it is finally needed. Per DC:
      - Security event 4794 ("An attempt was made to set the Directory Services Restore Mode
        administrator password"), logged on DCs each time it is set when User Account Management
        auditing is on. The newest one in the retained log is reported; older than -MaxAgeDays or
        none found is WARN.
      - DsrmAdminLogonBehavior (HKLM\System\CurrentControlSet\Control\Lsa): not set or 0 = DSRM
        logon only when booted into DSRM (OK); 1 = also when AD DS is stopped (WARN); 2 = always,
        including network logon to a running DC (CRITICAL: a known persistence technique).

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER MaxAgeDays
    DSRM password age reported as WARN. Default 180.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDsrmPasswordStatus.ps1

.NOTES
    Minimum rights: local administrator on the DCs (Security log and registry).
    Reset (not done here): ntdsutil "set dsrm password" "reset password on server null" q q, or
    "sync from domain account <account>" to keep it equal to a vaulted domain account.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 3650)]
    [int]$MaxAgeDays = 180,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$area = 'Recovery'
$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $behavior = Get-AdRegistryValue -ComputerName $dc -Key 'System\CurrentControlSet\Control\Lsa' -Name 'DsrmAdminLogonBehavior'
        $status = switch ("$behavior") { '' { 'OK' } '0' { 'OK' } '1' { 'WARN' } default { 'CRITICAL' } }
        Write-AdFinding -Area $area -Check 'DsrmAdminLogonBehavior' -Target $dc -Status $status -Detail $(if ($null -eq $behavior) { 'not set (DSRM boot only)' } else { "$behavior" }) -Fix $(if ($status -ne 'OK') { 'Delete the value or set it to 0, then find out who changed it and reset the DSRM password.' } else { '' })
    }
    catch { Write-AdFinding -Area $area -Check 'DsrmAdminLogonBehavior' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $latest = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'Security'; Id = 4794 } -MaxEvents 1) | Select-Object -First 1
        if ($latest) {
            $days = [int]((Get-Date) - $latest.TimeCreated).TotalDays
            Write-AdFinding -Area $area -Check 'DSRM password last set (event 4794)' -Target $dc -Status $(if ($days -gt $MaxAgeDays) { 'WARN' } else { 'OK' }) -Detail "$days day(s) ago ($($latest.TimeCreated))" -Fix $(if ($days -gt $MaxAgeDays) { 'Reset the DSRM password with ntdsutil and store it in your password vault.' } else { '' })
        }
        else {
            Write-AdFinding -Area $area -Check 'DSRM password last set (event 4794)' -Target $dc -Status 'WARN' -Detail 'No event 4794 in the retained Security log: age unknown.' -Fix 'If the DSRM password is not in your vault, reset it now with ntdsutil and record it.'
        }
    }
    catch { Write-AdFinding -Area $area -Check 'DSRM password last set (event 4794)' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'DSRM password status' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
