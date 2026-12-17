<#
.SYNOPSIS
    Lists Kerberoastable user accounts (user accounts with a service principal name) and why each
    one deserves a review.

.DESCRIPTION
    Read-only. Any domain user can request a service ticket for an account with an SPN and try to
    crack its password offline ("Kerberoasting", MITRE ATT&CK T1558.003). Risk is highest when the
    password is old or human-chosen, only RC4 is allowed, or the account is privileged.
    Findings per account: old password, AES not configured, privileged (adminCount=1).
    Verdicts: CRITICAL for an enabled privileged account; WARN for any other finding; OK otherwise.
    krbtgt is skipped. Nothing is changed.

.PARAMETER MaxPasswordAgeDays
    Flag passwords older than this. Default 365.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-SpnServiceAccounts.ps1 | Where-Object Findings

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Best fix: move the service to a group managed service account (gMSA); otherwise use a long
    random password (25+ characters) and set msDS-SupportedEncryptionTypes to AES only (0x18).
    Status: parsed, linted and behaviour-tested with stubbed AD cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$MaxPasswordAgeDays = 365,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$properties = 'ServicePrincipalName', 'PasswordLastSet', 'msDS-SupportedEncryptionTypes', 'adminCount'
$results = Get-ADUser -Filter 'ServicePrincipalName -like "*"' -Properties $properties @splat |
    Where-Object { $_.SamAccountName -ne 'krbtgt' } |
    ForEach-Object {
        $passwordLastSet = Get-AdValue $_ 'PasswordLastSet'
        $age = if ($passwordLastSet) { [int]((Get-Date) - $passwordLastSet).TotalDays } else { $null }
        # 0x8 = AES128, 0x10 = AES256
        $aes = ([int](Get-AdValue $_ 'msDS-SupportedEncryptionTypes') -band 0x18) -ne 0
        $privileged = (Get-AdValue $_ 'adminCount') -eq 1
        $findings = @()
        if ($null -eq $age) { $findings += 'password age unknown' }
        elseif ($age -gt $MaxPasswordAgeDays) { $findings += 'old password' }
        if (-not $aes) { $findings += 'AES not configured' }
        if ($privileged) { $findings += 'privileged (adminCount=1)' }
        $enabled = [bool](Get-AdValue $_ 'Enabled')
        $status = if ($privileged -and $enabled) { 'CRITICAL' } elseif ($findings.Count -gt 0) { 'WARN' } else { 'OK' }
        [pscustomobject]@{
            Account         = $_.SamAccountName
            Enabled         = Get-AdValue $_ 'Enabled'
            PasswordAgeDays = $age
            AesConfigured   = $aes
            Spns            = (@(Get-AdValue $_ 'ServicePrincipalName') -join ';')
            Findings        = ($findings -join '; ')
            Status          = $status
            Fix             = $(if ($status -eq 'OK') { '' } elseif ($privileged) { 'Remove the SPN from the privileged account or move the service to a gMSA; rotate its password now.' } else { 'Move to a gMSA, or set a 25+ character random password and AES-only encryption types.' })
        }
    }

Export-AdReport -InputObject $results -Title 'Kerberoastable service accounts' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
