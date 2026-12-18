<#
.SYNOPSIS
    Lists members of the most privileged Active Directory groups (recursive) with a verdict for
    each, for a privileged-access review.

.DESCRIPTION
    Read-only. Covers Domain Admins, Enterprise Admins, Schema Admins, Administrators, Account
    Operators, Server Operators, Backup Operators, Print Operators, DnsAdmins, Group Policy Creator
    Owners, Key Admins and Enterprise Key Admins, including nested members. Verdicts:
      WARN  disabled member (remove it), password never expires, no logon for -StaleDays days,
            any member of Schema Admins or Enterprise Admins (Microsoft's guidance is to keep them
            empty except during planned changes), any member of Account/Server/Print Operators
            (legacy groups that should be empty);
      OK    everything else.
    Enterprise Admins, Schema Admins and Enterprise Key Admins exist only in the forest root
    domain and are skipped elsewhere.

.PARAMETER StaleDays
    Days without logon that count as stale. Default 90.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional CSV path. -OutputCsv still works as an alias.

.EXAMPLE
    .\Get-PrivilegedGroupMembers.ps1 -CsvPath .\privileged.csv

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Membership history: Get-AdPrivilegedGroupHistory.ps1.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(30, 3650)]
    [int]$StaleDays = 90,
    [string]$Server,
    [string]$HtmlReport,
    [Alias('OutputCsv')]
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$groups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators',
'Backup Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners', 'Key Admins', 'Enterprise Key Admins'
$shouldBeEmpty = 'Enterprise Admins', 'Schema Admins', 'Account Operators', 'Server Operators', 'Print Operators'

$results = foreach ($group in $groups) {
    try { $members = @(Get-ADGroupMember -Identity $group -Recursive @splat) }
    catch {
        Write-Verbose "Group '$group' not read: $($_.Exception.Message)"
        continue
    }
    foreach ($member in $members) {
        $detail = $null
        if ($member.objectClass -eq 'user') {
            $detail = Get-ADUser -Identity $member.DistinguishedName -Properties Enabled, LastLogonTimestamp, PasswordNeverExpires @splat
        }
        $last = ConvertFrom-AdFileTime (Get-AdValue $detail 'LastLogonTimestamp')
        $findings = @()
        if ($detail -and -not (Get-AdValue $detail 'Enabled')) { $findings += 'disabled' }
        if ($detail -and (Get-AdValue $detail 'PasswordNeverExpires')) { $findings += 'password never expires' }
        if ($detail -and (-not $last -or $last -lt (Get-Date).AddDays(-$StaleDays))) { $findings += "no logon for $StaleDays+ days" }
        if ($shouldBeEmpty -contains $group) { $findings += 'group should normally be empty' }
        [pscustomobject]@{
            Group                = $group
            Member               = $member.SamAccountName
            Type                 = $member.objectClass
            Enabled              = Get-AdValue $detail 'Enabled'
            LastLogon            = $(if ($last) { $last.ToString('yyyy-MM-dd') } else { '' })
            PasswordNeverExpires = Get-AdValue $detail 'PasswordNeverExpires'
            Status               = $(if ($findings.Count) { 'WARN' } else { 'OK' })
            Findings             = $findings -join '; '
            Fix                  = $(if ($findings.Count) { 'Remove members that do not need standing access; use separate admin accounts and just-in-time membership.' } else { '' })
        }
    }
}

Export-AdReport -InputObject $results -Title 'Privileged group members' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
