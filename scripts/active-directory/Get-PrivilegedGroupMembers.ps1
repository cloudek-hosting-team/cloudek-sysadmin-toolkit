<#
.SYNOPSIS
    Lists members of the most privileged Active Directory groups (recursive) for an access review.

.DESCRIPTION
    Read-only. Reports members of Domain Admins, Enterprise Admins, Schema Admins, Administrators,
    Account Operators, Server Operators, Backup Operators and Print Operators, including nested
    members, with enabled state and last logon. Use it for periodic privileged-access reviews.

.PARAMETER OutputCsv
    Optional CSV path.

.EXAMPLE
    .\Get-PrivilegedGroupMembers.ps1 -OutputCsv .\privileged.csv

.NOTES
    Needs the ActiveDirectory module (RSAT). Status: syntax-checked and linted; run it against a test domain first.
#>
[CmdletBinding()]
param(
    [string]$OutputCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$groups = 'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
          'Account Operators', 'Server Operators', 'Backup Operators', 'Print Operators'

$rows = foreach ($group in $groups) {
    try {
        $members = Get-ADGroupMember -Identity $group -Recursive -ErrorAction Stop
    }
    catch {
        Write-Warning "Could not read group '$group': $($_.Exception.Message)"
        continue
    }
    foreach ($member in $members) {
        $detail = $null
        if ($member.objectClass -eq 'user') {
            $detail = Get-ADUser -Identity $member -Properties Enabled, LastLogonTimestamp, PasswordNeverExpires
        }
        [pscustomobject]@{
            Group                = $group
            Member               = $member.SamAccountName
            Type                 = $member.objectClass
            Enabled              = if ($detail) { $detail.Enabled } else { '' }
            LastLogon            = if ($detail -and $detail.LastLogonTimestamp) { [datetime]::FromFileTime($detail.LastLogonTimestamp).ToString('yyyy-MM-dd') } else { '' }
            PasswordNeverExpires = if ($detail) { $detail.PasswordNeverExpires } else { '' }
        }
    }
}

$rows | Sort-Object Group, Member | Format-Table -AutoSize
if ($OutputCsv) {
    $rows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Report written to $OutputCsv"
}
