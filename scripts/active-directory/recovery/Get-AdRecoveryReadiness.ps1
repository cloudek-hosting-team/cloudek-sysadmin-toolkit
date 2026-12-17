<#
.SYNOPSIS
    Collects the facts you want on paper before an Active Directory forest recovery.

.DESCRIPTION
    Read-only. Reports functional levels, domain controllers, FSMO role holders, the age of the
    krbtgt password, whether the AD Recycle Bin is on, and the tombstone lifetime. Save the output
    somewhere you can open when Active Directory is down.
    Background: https://www.cloudekhosting.com/blog/active-directory-recovery-after-compromise.html

.PARAMETER KrbtgtMaxAgeDays
    Flag the krbtgt password as REVIEW when it is older than this. Default 180.

.EXAMPLE
    .\Get-AdRecoveryReadiness.ps1 | Export-Csv .\recovery-facts.csv -NoTypeInformation

.NOTES
    Needs the ActiveDirectory module (RSAT) and read access. Covers the current domain only.
    Status: linted and tested with stubbed AD cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$KrbtgtMaxAgeDays = 180
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory

function Format-Fact([string]$Check, $Value, [string]$Status = 'INFO') {
    [pscustomobject]@{ Check = $Check; Value = "$Value"; Status = $Status }
}

$forest = Get-ADForest
$domain = Get-ADDomain

Format-Fact 'Forest functional level' $forest.ForestMode
Format-Fact 'Domain functional level' $domain.DomainMode
Format-Fact 'Schema master' $forest.SchemaMaster
Format-Fact 'Domain naming master' $forest.DomainNamingMaster
Format-Fact 'PDC emulator' $domain.PDCEmulator
Format-Fact 'RID master' $domain.RIDMaster
Format-Fact 'Infrastructure master' $domain.InfrastructureMaster

$dcs = @(Get-ADDomainController -Filter *)
foreach ($dc in $dcs) {
    Format-Fact 'Domain controller' ('{0} | site {1} | GC {2} | read-only {3} | {4}' -f $dc.HostName, $dc.Site, $dc.IsGlobalCatalog, $dc.IsReadOnly, $dc.OperatingSystem)
}
$writable = @($dcs | Where-Object { -not $_.IsReadOnly }).Count
Format-Fact 'Writable domain controllers' $writable $(if ($writable -ge 2) { 'OK' } else { 'REVIEW' })

$krbtgt = Get-ADUser -Identity krbtgt -Properties PasswordLastSet
if ($krbtgt.PasswordLastSet) {
    $age = [int]((Get-Date) - $krbtgt.PasswordLastSet).TotalDays
    Format-Fact 'krbtgt password age (days)' $age $(if ($age -le $KrbtgtMaxAgeDays) { 'OK' } else { 'REVIEW' })
} else {
    Format-Fact 'krbtgt password age (days)' 'not readable' 'UNKNOWN'
}

try {
    $bin = Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"'
    $on = @($bin.EnabledScopes).Count -gt 0
    Format-Fact 'AD Recycle Bin enabled' $on $(if ($on) { 'OK' } else { 'REVIEW' })
} catch {
    Format-Fact 'AD Recycle Bin enabled' $_.Exception.Message 'UNKNOWN'
}

try {
    $config = (Get-ADRootDSE).configurationNamingContext
    $service = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$config" -Properties tombstoneLifetime
    if ($service.tombstoneLifetime) {
        Format-Fact 'Tombstone lifetime (days)' $service.tombstoneLifetime
    } else {
        Format-Fact 'Tombstone lifetime (days)' 'not set (default applies)'
    }
} catch {
    Format-Fact 'Tombstone lifetime (days)' $_.Exception.Message 'UNKNOWN'
}
