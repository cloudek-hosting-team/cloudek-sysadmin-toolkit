<#
.SYNOPSIS
    Checks the settings that open Active Directory to anonymous or very broad reads: the
    Pre-Windows 2000 Compatible Access group, anonymous LDAP operations (dSHeuristics) and the
    Guest account.

.DESCRIPTION
    Read-only.
      Pre-Windows 2000 Compatible Access (S-1-5-32-554) members:
        Anonymous Logon (S-1-5-7) or Everyone (S-1-1-0)  CRITICAL  anonymous users can read users
                                                                   and groups
        Authenticated Users (S-1-5-11)                   WARN      broad read of attributes that
                                                                   newer installs restrict
      dSHeuristics 7th character (fLDAPBlockAnonOps) = 2  CRITICAL  anonymous LDAP operations allowed
                                                                    beyond rootDSE (MS-ADTS)
      Guest account (RID 501) enabled                     CRITICAL

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdAnonymousAccess.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Before removing Authenticated Users from Pre-Windows 2000 Compatible Access, test old
    applications and NAS devices that query group membership.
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
$domain = Get-ADDomain @splat
$area = 'Security'
$results = [System.Collections.Generic.List[object]]::new()

$group = Get-ADGroup -Identity 'S-1-5-32-554' -Properties member @splat
$members = @(Get-AdValue $group 'member')
foreach ($member in $members) {
    $sid = if ("$member" -match '^CN=(?<sid>S-1-[0-9\-]+),') { $Matches['sid'] } else { '' }
    switch ($sid) {
        'S-1-5-7' { $results.Add((Write-AdFinding -Area $area -Check 'Pre-Windows 2000 Compatible Access' -Target 'Anonymous Logon' -Status 'CRITICAL' -Detail $member -Fix 'Remove Anonymous Logon from the group after checking no legacy system needs anonymous reads.')) }
        'S-1-1-0' { $results.Add((Write-AdFinding -Area $area -Check 'Pre-Windows 2000 Compatible Access' -Target 'Everyone' -Status 'CRITICAL' -Detail $member -Fix 'Remove Everyone from the group (Everyone includes anonymous users when EveryoneIncludesAnonymous is set).')) }
        'S-1-5-11' { $results.Add((Write-AdFinding -Area $area -Check 'Pre-Windows 2000 Compatible Access' -Target 'Authenticated Users' -Status 'WARN' -Detail $member -Fix 'Remove Authenticated Users once you have tested old applications; it grants broad read of user and group attributes.')) }
        default { $results.Add((Write-AdFinding -Area $area -Check 'Pre-Windows 2000 Compatible Access' -Target "$member" -Status 'INFO' -Detail 'Member')) }
    }
}
if ($members.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Pre-Windows 2000 Compatible Access' -Target '(group)' -Status 'OK' -Detail 'No members.')) }

$config = (Get-ADRootDSE @splat).configurationNamingContext
$directoryService = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$config" -Properties dSHeuristics @splat
$heuristics = "$(Get-AdValue $directoryService 'dSHeuristics')"
if ($heuristics.Length -ge 7 -and $heuristics[6] -eq '2') {
    $results.Add((Write-AdFinding -Area $area -Check 'Anonymous LDAP operations (dSHeuristics)' -Target 'forest' -Status 'CRITICAL' -Detail "dSHeuristics=$heuristics" -Fix 'Set the 7th character of dSHeuristics back to 0 (change only that character) unless a documented application needs anonymous LDAP.'))
}
else {
    $results.Add((Write-AdFinding -Area $area -Check 'Anonymous LDAP operations (dSHeuristics)' -Target 'forest' -Status 'OK' -Detail $(if ($heuristics) { "dSHeuristics=$heuristics" } else { 'not set (anonymous limited to rootDSE)' })))
}

$guest = Get-ADUser -Identity "$($domain.DomainSID.Value)-501" @splat
$enabled = [bool](Get-AdValue $guest 'Enabled')
$results.Add((Write-AdFinding -Area $area -Check 'Guest account' -Target "$($guest.SamAccountName)" -Status $(if ($enabled) { 'CRITICAL' } else { 'OK' }) -Detail "Enabled=$enabled" -Fix $(if ($enabled) { 'Disable the domain Guest account.' } else { '' })))

Export-AdReport -InputObject $results -Title 'Anonymous and broad access' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
