<#
.SYNOPSIS
    Finds accounts that do not require Kerberos pre-authentication (AS-REP roastable).

.DESCRIPTION
    Read-only. When "Do not require Kerberos preauthentication" (userAccountControl flag
    DONT_REQ_PREAUTH, 0x400000) is set, anyone can request an AS-REP for the account and crack the
    password offline ("AS-REP roasting", MITRE ATT&CK T1558.004).
    Verdicts: CRITICAL for an enabled privileged account (adminCount=1), WARN for other enabled
    accounts, INFO for disabled accounts.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Find-AdAsRepRoastableAccounts.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$users = @(Get-ADUser -LDAPFilter '(userAccountControl:1.2.840.113556.1.4.803:=4194304)' -Properties adminCount, PasswordLastSet, userAccountControl @splat)

$results = foreach ($user in $users) {
    $enabled = [bool](Get-AdValue $user 'Enabled')
    $privileged = (Get-AdValue $user 'adminCount') -eq 1
    $status = if (-not $enabled) { 'INFO' } elseif ($privileged) { 'CRITICAL' } else { 'WARN' }
    Write-AdFinding -Area 'Security' -Check 'Kerberos pre-authentication not required' -Target $user.SamAccountName -Status $status `
        -Detail ("Enabled {0}; privileged {1}; password age {2} days" -f $enabled, $privileged, (Get-AdDaysSince (Get-AdValue $user 'PasswordLastSet'))) `
        -Fix 'Clear "Do not require Kerberos preauthentication" on the account (Set-ADAccountControl -DoesNotRequirePreAuth $false) unless a documented legacy system needs it; then reset the password.'
}
if ($users.Count -eq 0) {
    $results = @(Write-AdFinding -Area 'Security' -Check 'Kerberos pre-authentication not required' -Target '(domain)' -Status 'OK' -Detail 'No account has DONT_REQ_PREAUTH set.')
}

Export-AdReport -InputObject $results -Title 'AS-REP roastable accounts' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
