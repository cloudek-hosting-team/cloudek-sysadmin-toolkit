<#
.SYNOPSIS
    Finds enabled Active Directory user and computer accounts that have not signed in for N days.

.DESCRIPTION
    Read-only. Uses LastLogonTimestamp (replicated roughly every 14 days, so use a threshold of
    30 days or more). Also flags accounts whose password never expires. Nothing is disabled or
    deleted. Review the output before acting.

.PARAMETER DaysInactive
    Inactivity threshold in days. Default 90.

.PARAMETER OutputFolder
    Folder for the CSV reports. Default: current directory.

.EXAMPLE
    .\Get-StaleAdAccounts.ps1 -DaysInactive 120 -OutputFolder C:\Reports

.NOTES
    Needs the ActiveDirectory module (RSAT) and read access to the domain.
    Status: syntax-checked and linted; run it against a test domain first.
#>
[CmdletBinding()]
param(
    [ValidateRange(30, 3650)]
    [int]$DaysInactive = 90,
    [string]$OutputFolder = (Get-Location).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

Import-Module ActiveDirectory
$cutoff = (Get-Date).AddDays(-$DaysInactive)

$users = Get-ADUser -Filter { Enabled -eq $true } -Properties LastLogonTimestamp, PasswordNeverExpires, whenCreated |
    Where-Object { $_.whenCreated -lt $cutoff } |
    ForEach-Object {
        $last = if ($_.LastLogonTimestamp) { [datetime]::FromFileTime($_.LastLogonTimestamp) } else { $null }
        if (-not $last -or $last -lt $cutoff) {
            [pscustomobject]@{
                Name                 = $_.SamAccountName
                LastLogon            = if ($last) { $last.ToString('yyyy-MM-dd') } else { 'never' }
                PasswordNeverExpires = $_.PasswordNeverExpires
                Created              = $_.whenCreated.ToString('yyyy-MM-dd')
                DistinguishedName    = $_.DistinguishedName
            }
        }
    }

$computers = Get-ADComputer -Filter { Enabled -eq $true } -Properties LastLogonTimestamp, OperatingSystem, whenCreated |
    Where-Object { $_.whenCreated -lt $cutoff } |
    ForEach-Object {
        $last = if ($_.LastLogonTimestamp) { [datetime]::FromFileTime($_.LastLogonTimestamp) } else { $null }
        if (-not $last -or $last -lt $cutoff) {
            [pscustomobject]@{
                Name              = $_.Name
                LastLogon         = if ($last) { $last.ToString('yyyy-MM-dd') } else { 'never' }
                OperatingSystem   = $_.OperatingSystem
                Created           = $_.whenCreated.ToString('yyyy-MM-dd')
                DistinguishedName = $_.DistinguishedName
            }
        }
    }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$userFile = Join-Path $OutputFolder "StaleUsers_$stamp.csv"
$computerFile = Join-Path $OutputFolder "StaleComputers_$stamp.csv"
@($users) | Export-Csv -LiteralPath $userFile -NoTypeInformation -Encoding UTF8
@($computers) | Export-Csv -LiteralPath $computerFile -NoTypeInformation -Encoding UTF8

Write-Host ("{0} stale user(s) -> {1}" -f @($users).Count, $userFile)
Write-Host ("{0} stale computer(s) -> {1}" -f @($computers).Count, $computerFile)
