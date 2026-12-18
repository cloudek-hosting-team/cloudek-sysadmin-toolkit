<#
.SYNOPSIS
    Finds enabled Active Directory user and computer accounts that have not signed in for N days.

.DESCRIPTION
    Read-only. Uses lastLogonTimestamp (replicated, but only updated roughly every 9-14 days, so use
    a threshold of 30 days or more). Accounts created within the threshold are skipped.
    Verdicts: CRITICAL for a stale privileged account (adminCount=1), WARN for other stale
    accounts. Nothing is disabled or deleted. Review the output before acting.

.PARAMETER DaysInactive
    Inactivity threshold in days. Default 90.

.PARAMETER OutputFolder
    Optional folder: writes StaleUsers_<time>.csv and StaleComputers_<time>.csv there (the
    behaviour of earlier versions of this script).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for one CSV with users and computers.

.EXAMPLE
    .\Get-StaleAdAccounts.ps1 -DaysInactive 120 | Where-Object Status -eq 'CRITICAL'

.EXAMPLE
    .\Get-StaleAdAccounts.ps1 -OutputFolder C:\Reports

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Disable first, wait, then delete: and check service accounts and computers that only sign in
    rarely (for example DR servers) before disabling them.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(30, 3650)]
    [int]$DaysInactive = 90,
    [string]$OutputFolder,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$cutoff = (Get-Date).AddDays(-$DaysInactive)

function ConvertTo-StaleRow($Account, [string]$Type) {
    $last = ConvertFrom-AdFileTime (Get-AdValue $Account 'LastLogonTimestamp')
    if ($last -and $last -ge $cutoff) { return }
    $privileged = (Get-AdValue $Account 'adminCount') -eq 1
    [pscustomobject]@{
        Type                 = $Type
        Name                 = $(if ($Type -eq 'User') { $Account.SamAccountName } else { $Account.Name })
        LastLogon            = $(if ($last) { $last.ToString('yyyy-MM-dd') } else { 'never' })
        DaysInactive         = $(if ($last) { [int]((Get-Date) - $last).TotalDays } else { $null })
        PasswordNeverExpires = Get-AdValue $Account 'PasswordNeverExpires'
        OperatingSystem      = Get-AdValue $Account 'OperatingSystem'
        Created              = ([datetime]$Account.whenCreated).ToString('yyyy-MM-dd')
        DistinguishedName    = $Account.DistinguishedName
        Status               = $(if ($privileged) { 'CRITICAL' } else { 'WARN' })
        Fix                  = $(if ($privileged) { 'Stale privileged account: remove it from admin groups and disable it.' } else { 'Confirm with the owner, disable, and delete after a waiting period.' })
    }
}

$users = @(Get-ADUser -Filter 'Enabled -eq $true' -Properties LastLogonTimestamp, PasswordNeverExpires, whenCreated, adminCount @splat |
        Where-Object { $_.whenCreated -lt $cutoff } | ForEach-Object { ConvertTo-StaleRow $_ 'User' })
$computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties LastLogonTimestamp, OperatingSystem, whenCreated, adminCount @splat |
        Where-Object { $_.whenCreated -lt $cutoff } | ForEach-Object { ConvertTo-StaleRow $_ 'Computer' })
$results = @($users) + @($computers)

if ($OutputFolder) {
    $stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
    $users | Export-Csv -LiteralPath (Join-Path $OutputFolder "StaleUsers_$stamp.csv") -NoTypeInformation -Encoding UTF8
    $computers | Export-Csv -LiteralPath (Join-Path $OutputFolder "StaleComputers_$stamp.csv") -NoTypeInformation -Encoding UTF8
    Write-Verbose ("{0} stale user(s) and {1} stale computer(s) written to {2}" -f $users.Count, $computers.Count, $OutputFolder)
}

Export-AdReport -InputObject $results -Title "Stale accounts ($DaysInactive days)" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
