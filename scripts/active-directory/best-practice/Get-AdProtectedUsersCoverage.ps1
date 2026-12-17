<#
.SYNOPSIS
    Shows which privileged accounts are not in the Protected Users group, and which members of the
    group should not be there.

.DESCRIPTION
    Read-only. Protected Users (RID 525) blocks NTLM, DES/RC4 pre-authentication, delegation and
    credential caching for its members, which removes many credential-theft paths for admins.
    Verdicts:
      WARN  enabled privileged user account (adminCount=1) that is not a member;
      WARN  computer or service account in the group (Microsoft says not to add them: they
            fail to authenticate);
      WARN  domain functional level below Windows Server 2012 R2 (DC-side protections need it);
      OK    covered.
    Test before adding accounts: members cannot use NTLM, so apps that only do NTLM will fail.
    Keep at least one break-glass admin account outside the group.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdProtectedUsersCoverage.ps1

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
$domain = Get-ADDomain @splat
$area = 'Best practice'
$results = [System.Collections.Generic.List[object]]::new()

if ("$($domain.DomainMode)" -match '2000|2003|2008|2012Domain$') {
    $results.Add((Write-AdFinding -Area $area -Check 'Domain level for Protected Users' -Target $domain.DNSRoot -Status 'WARN' -Detail "$($domain.DomainMode)" -Fix 'Raise the domain functional level to at least Windows Server 2012 R2 to get the DC-side protections.'))
}

try { $members = @(Get-ADGroupMember -Identity "$($domain.DomainSID.Value)-525" -Recursive @splat) }
catch {
    $results.Add((Write-AdFinding -Area $area -Check 'Protected Users group' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'The group appears once a Windows Server 2012 R2 or later DC holds the PDC emulator role.'))
    $members = $null
}

if ($null -ne $members) {
    $memberDns = @($members | ForEach-Object { $_.DistinguishedName })
    foreach ($member in $members) {
        if ($member.objectClass -ne 'user' -or "$($member.SamAccountName)".EndsWith('$')) {
            $results.Add((Write-AdFinding -Area $area -Check 'Should not be in Protected Users' -Target $member.SamAccountName -Status 'WARN' -Detail $member.objectClass -Fix 'Remove computer and service accounts: they cannot authenticate as members.'))
        }
    }
    $admins = @(Get-ADUser -LDAPFilter '(adminCount=1)' -Properties Enabled @splat | Where-Object { (Get-AdValue $_ 'Enabled') -and $_.SamAccountName -ne 'krbtgt' })
    foreach ($admin in $admins) {
        if ($memberDns -contains $admin.DistinguishedName) {
            $results.Add((Write-AdFinding -Area $area -Check 'Privileged account in Protected Users' -Target $admin.SamAccountName -Status 'OK'))
        }
        else {
            $results.Add((Write-AdFinding -Area $area -Check 'Privileged account in Protected Users' -Target $admin.SamAccountName -Status 'WARN' -Detail 'Not a member.' -Fix 'Add after testing (no NTLM, no delegation, no cached logon); keep one break-glass account outside.'))
        }
    }
}

Export-AdReport -InputObject $results -Title 'Protected Users coverage' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
