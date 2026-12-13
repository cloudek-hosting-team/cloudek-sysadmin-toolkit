<#
.SYNOPSIS
    Lists user accounts with a service principal name, and why each one deserves a review.

.DESCRIPTION
    Read-only. Accounts with an SPN are targets for Kerberoasting. Flags old passwords, accounts
    without AES Kerberos encryption configured, and accounts that are or were privileged
    (adminCount = 1). Nothing is changed.

.PARAMETER MaxPasswordAgeDays
    Flag passwords older than this. Default 365.

.EXAMPLE
    .\Get-SpnServiceAccounts.ps1 | Where-Object Findings

.NOTES
    Needs the ActiveDirectory module (RSAT) and read access.
    Status: linted and tested with stubbed AD cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$MaxPasswordAgeDays = 365
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

$properties = 'ServicePrincipalName', 'PasswordLastSet', 'msDS-SupportedEncryptionTypes', 'adminCount'
Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties $properties |
    Where-Object { $_.SamAccountName -ne 'krbtgt' } |
    ForEach-Object {
        $age = if ($_.PasswordLastSet) { [int]((Get-Date) - $_.PasswordLastSet).TotalDays } else { $null }
        # 0x8 = AES128, 0x10 = AES256
        $aes = ([int]$_.'msDS-SupportedEncryptionTypes' -band 0x18) -ne 0
        $findings = @()
        if ($null -eq $age) { $findings += 'password age unknown' }
        elseif ($age -gt $MaxPasswordAgeDays) { $findings += 'old password' }
        if (-not $aes) { $findings += 'AES not configured' }
        if ($_.adminCount -eq 1) { $findings += 'privileged (adminCount=1)' }
        [pscustomobject]@{
            Account         = $_.SamAccountName
            Enabled         = $_.Enabled
            PasswordAgeDays = $age
            AesConfigured   = $aes
            Spns            = (@($_.ServicePrincipalName) -join ';')
            Findings        = ($findings -join '; ')
        }
    }
