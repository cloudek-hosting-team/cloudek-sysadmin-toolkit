<#
.SYNOPSIS
    Reports the tombstone and deleted-object lifetimes and finds DCs that have not replicated for
    longer than the tombstone lifetime.

.DESCRIPTION
    Read-only. The tombstone lifetime (TSL) limits how old a usable backup can be and how long a
    DC may stay offline. A DC that has not replicated a partition for longer than the TSL can
    reintroduce deleted objects (lingering objects) and must not simply be reconnected.
      - tombstoneLifetime not set means 60 days (forests created before Windows Server 2003 SP1);
        less than 180 days is reported as WARN.
      - msDS-DeletedObjectLifetime (Recycle Bin window) not set means it equals the TSL.
      - Any inbound link whose last success is older than the TSL is CRITICAL.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdTombstoneLifetime.ps1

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
$area = 'Health'
$config = (Get-ADRootDSE @splat).configurationNamingContext
$service = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$config" -Properties tombstoneLifetime, 'msDS-DeletedObjectLifetime' @splat
$tsl = Get-AdValue $service 'tombstoneLifetime'
$dol = Get-AdValue $service 'msDS-DeletedObjectLifetime'
$effectiveTsl = if ($tsl) { [int]$tsl } else { 60 }

$results = [System.Collections.Generic.List[object]]::new()
$results.Add((Write-AdFinding -Area $area -Check 'Tombstone lifetime (days)' -Target $config -Status $(if ($effectiveTsl -lt 180) { 'WARN' } else { 'OK' }) -Detail $(if ($tsl) { "$tsl" } else { 'not set (60 days applies)' }) -Fix $(if ($effectiveTsl -lt 180) { 'Microsoft''s default for new forests is 180 days; a short TSL limits how old a restorable backup can be.' } else { '' })))
$results.Add((Write-AdFinding -Area $area -Check 'Deleted object lifetime (days)' -Target $config -Status 'INFO' -Detail $(if ($dol) { "$dol" } else { "not set (equals tombstone lifetime: $effectiveTsl)" })))

try {
    $domain = (Get-ADDomain @splat).DNSRoot
    $stale = @(Get-ADReplicationPartnerMetadata -Target $domain -Scope Domain -Partition * -PartnerType Inbound @splat | Where-Object {
            $last = Get-AdValue $_ 'LastReplicationSuccess'
            -not $last -or ((Get-Date) - [datetime]$last).TotalDays -gt $effectiveTsl
        })
    if ($stale.Count -eq 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'DCs past tombstone lifetime' -Target $domain -Status 'OK' -Detail 'Every inbound link replicated within the TSL.'))
    }
    foreach ($link in $stale) {
        $results.Add((Write-AdFinding -Area $area -Check 'DCs past tombstone lifetime' -Target $link.Server -Status 'CRITICAL' -Detail "Partition $(Get-AdValue $link 'Partition') last success $(Get-AdValue $link 'LastReplicationSuccess')" -Fix 'Do not force replication or turn off strict consistency. Check for lingering objects (Find-AdLingeringObjects.ps1); usually the DC is demoted (forcibly if needed) and rebuilt.'))
    }
}
catch {
    $results.Add((Write-AdFinding -Area $area -Check 'DCs past tombstone lifetime' -Target '' -Status 'UNKNOWN' -Detail $_.Exception.Message))
}

Export-AdReport -InputObject $results -Title 'Tombstone lifetime' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
