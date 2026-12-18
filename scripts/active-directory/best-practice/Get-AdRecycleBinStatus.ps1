<#
.SYNOPSIS
    Checks whether the AD Recycle Bin is enabled and how long deleted objects can be restored.

.DESCRIPTION
    Read-only. Without the Recycle Bin, restoring a deleted user or OU with its group memberships
    needs an authoritative restore from backup. Verdicts: WARN when it is off, OK when on. It also
    reports the deleted object lifetime (msDS-DeletedObjectLifetime, defaults to the tombstone
    lifetime) and how many deleted objects are currently restorable.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdRecycleBinStatus.ps1

.NOTES
    Minimum rights: Domain Users (read); counting deleted objects needs rights to list the Deleted
    Objects container (Domain Admins by default; the count shows UNKNOWN otherwise).
    Enabling it (Enable-ADOptionalFeature) cannot be undone and needs forest level 2008 R2.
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
$area = 'Best practice'
$results = [System.Collections.Generic.List[object]]::new()

$feature = Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' @splat
$enabled = @(Get-AdValue $feature 'EnabledScopes').Count -gt 0
$results.Add((Write-AdFinding -Area $area -Check 'AD Recycle Bin' -Target (Get-ADForest @splat).Name -Status $(if ($enabled) { 'OK' } else { 'WARN' }) -Detail "Enabled=$enabled" -Fix $(if (-not $enabled) { 'Enable it (Enable-ADOptionalFeature "Recycle Bin Feature" -Scope ForestOrConfigurationSet -Target <forest>); it is irreversible but has no known downside on current levels.' } else { '' })))

$config = (Get-ADRootDSE @splat).configurationNamingContext
$service = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$config" -Properties tombstoneLifetime, 'msDS-DeletedObjectLifetime' @splat
$tsl = Get-AdValue $service 'tombstoneLifetime'
$dol = Get-AdValue $service 'msDS-DeletedObjectLifetime'
$window = if ($dol) { [int]$dol } elseif ($tsl) { [int]$tsl } else { 60 }
$results.Add((Write-AdFinding -Area $area -Check 'Restore window (days)' -Target 'msDS-DeletedObjectLifetime' -Status 'INFO' -Detail "$window"))

if ($enabled) {
    try {
        $count = @(Get-ADObject -LDAPFilter '(isDeleted=TRUE)' -IncludeDeletedObjects -SearchBase "CN=Deleted Objects,$((Get-ADDomain @splat).DistinguishedName)" -ResultSetSize 50000 @splat).Count
        $results.Add((Write-AdFinding -Area $area -Check 'Restorable deleted objects' -Target 'Deleted Objects' -Status 'INFO' -Detail "$count (use recovery/Restore-AdDeletedObject.ps1 to restore)"))
    }
    catch { $results.Add((Write-AdFinding -Area $area -Check 'Restorable deleted objects' -Target 'Deleted Objects' -Status 'UNKNOWN' -Detail $_.Exception.Message)) }
}

Export-AdReport -InputObject $results -Title 'AD Recycle Bin' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
