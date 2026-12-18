<#
.SYNOPSIS
    Shows when each Active Directory partition was last backed up, from replication metadata.

.DESCRIPTION
    Read-only. Every supported AD-aware backup (system state) updates the dSASignature attribute on
    the head of each naming context it backs up, and that change replicates. So the
    LastOriginatingChangeTime of dSASignature is the last backup of that partition by any DC
    (the same data as "repadmin /showbackup").
    Verdicts per partition: CRITICAL when never backed up or older than half the tombstone lifetime
    (a backup older than the TSL cannot be restored); WARN when older than -WarnDays; OK otherwise.

.PARAMETER WarnDays
    Backup age reported as WARN. Default 7.

.PARAMETER Server
    Domain controller to read metadata from. Default: the PDC emulator.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdBackupStatus.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    A recent date proves a backup ran, not that it can be restored: test restores in an isolated lab.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 180)]
    [int]$WarnDays = 7,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

if (-not $Server) { $Server = (Get-ADDomain).PDCEmulator }
$rootDse = Get-ADRootDSE -Server $Server
$service = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$($rootDse.configurationNamingContext)" -Properties tombstoneLifetime -Server $Server
$tsl = if (Get-AdValue $service 'tombstoneLifetime') { [int]$service.tombstoneLifetime } else { 60 }

$results = foreach ($partition in @($rootDse.namingContexts)) {
    try {
        $meta = Get-ADReplicationAttributeMetadata -Object "$partition" -Server $Server -Properties dSASignature | Where-Object { (Get-AdValue $_ 'AttributeName') -eq 'dSASignature' } | Select-Object -First 1
        $when = Get-AdValue $meta 'LastOriginatingChangeTime'
        $days = if ($when -and ([datetime]$when).Year -gt 1601) { [int]((Get-Date) - [datetime]$when).TotalDays } else { $null }
        $status = if ($null -eq $days -or $days -gt ($tsl / 2)) { 'CRITICAL' } elseif ($days -gt $WarnDays) { 'WARN' } else { 'OK' }
        Write-AdFinding -Area 'Recovery' -Check 'Last backup' -Target "$partition" -Status $status -Detail $(if ($null -eq $days) { 'never backed up' } else { "$days day(s) ago ($when); tombstone lifetime $tsl days" }) -Fix $(if ($status -ne 'OK') { 'Back up the system state of at least two DCs per domain daily (Windows Server Backup: wbadmin start systemstatebackup, or your backup product in AD-aware mode).' } else { '' })
    }
    catch { Write-AdFinding -Area 'Recovery' -Check 'Last backup' -Target "$partition" -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'AD backup status' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
