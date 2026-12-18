<#
.SYNOPSIS
    Reports the password age of krbtgt and every RODC krbtgt_<number> account.

.DESCRIPTION
    Read-only. The krbtgt key signs every Kerberos ticket in the domain. If it leaks, an attacker
    can forge tickets ("Golden Ticket") until the password has been reset twice. An old krbtgt
    password also means nobody has practised the reset.
    Verdicts: OK up to -WarnDays (default 180), WARN up to -CriticalDays (default 730), CRITICAL
    beyond that.

.PARAMETER WarnDays
    Age reported as WARN. Default 180.

.PARAMETER CriticalDays
    Age reported as CRITICAL. Default 730.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdKrbtgtPasswordAge.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Reset with Microsoft's published krbtgt reset script, one reset at a time, waiting at least the
    maximum ticket lifetime (10 hours by default) and full replication between the two resets.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$WarnDays = 180,
    [ValidateRange(1, 7300)]
    [int]$CriticalDays = 730,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$accounts = @(Get-ADUser -Filter 'SamAccountName -like "krbtgt*"' -Properties PasswordLastSet, 'msDS-KeyVersionNumber' @splat)

$results = foreach ($account in $accounts) {
    $age = Get-AdDaysSince (Get-AdValue $account 'PasswordLastSet')
    $status = if ($null -eq $age) { 'UNKNOWN' } elseif ($age -gt $CriticalDays) { 'CRITICAL' } elseif ($age -gt $WarnDays) { 'WARN' } else { 'OK' }
    $kind = if ($account.SamAccountName -eq 'krbtgt') { 'domain krbtgt' } else { 'RODC krbtgt' }
    Write-AdFinding -Area 'Security' -Check "krbtgt password age ($kind)" -Target $account.SamAccountName -Status $status `
        -Detail ("{0} days; key version {1}" -f $age, (Get-AdValue $account 'msDS-KeyVersionNumber')) `
        -Fix $(if ($status -eq 'OK') { '' } else { 'Plan a krbtgt reset with Microsoft''s reset script: reset once, wait for replication and the max ticket lifetime, then reset again.' })
}
if ($accounts.Count -eq 0) { $results = @(Write-AdFinding -Area 'Security' -Check 'krbtgt password age' -Target '(domain)' -Status 'UNKNOWN' -Detail 'krbtgt not readable.') }

Export-AdReport -InputObject $results -Title 'krbtgt password age' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
