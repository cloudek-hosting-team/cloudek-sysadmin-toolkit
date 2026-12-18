<#
.SYNOPSIS
    Checklist: could you do an authoritative restore of Active Directory today?

.DESCRIPTION
    Read-only. An authoritative restore (ntdsutil "authoritative restore" after a system state
    restore in DSRM) brings back deleted or damaged objects and makes them win over the copies on
    other DCs. It needs a backup newer than the tombstone lifetime, a known DSRM password and
    healthy replication. This script gathers the facts that can be read and lists the manual items:
      - last backup of each partition (Get-AdBackupStatus.ps1);
      - AD Recycle Bin (when on, most deletions can be undone without a restore);
      - tombstone lifetime;
      - DSRM logon behaviour and evidence of the DSRM password (Get-AdDsrmPasswordStatus.ps1);
      - at least two writable DCs and no replication failures;
      - INFO reminders for what only you can confirm (backup location, tested restore, documented
        ntdsutil steps including back-links for group memberships).

.PARAMETER SkipDcChecks
    Skip the per-DC DSRM checks (they need admin rights on every DC).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdAuthoritativeRestoreReadiness.ps1 -HtmlReport .\auth-restore-readiness.html

.NOTES
    Minimum rights: Domain Users for the directory checks; local administrator on the DCs for the
    DSRM checks. Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$SkipDcChecks,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$domain = Get-ADDomain @splat
$area = 'Recovery'
$results = [System.Collections.Generic.List[object]]::new()
function Add-ReadinessRow($Rows) { foreach ($row in @($Rows)) { if ($null -ne $row) { $results.Add($row) } } }

try { Add-ReadinessRow (& "$PSScriptRoot/Get-AdBackupStatus.ps1" -Server $(if ($Server) { $Server } else { $domain.PDCEmulator })) }
catch { $results.Add((Write-AdFinding -Area $area -Check 'Last backup' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message)) }

try { Add-ReadinessRow (& "$PSScriptRoot/../best-practice/Get-AdRecycleBinStatus.ps1" -Server $Server | Where-Object { $_.Check -in 'AD Recycle Bin', 'Restore window (days)' }) }
catch { $results.Add((Write-AdFinding -Area $area -Check 'AD Recycle Bin' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message)) }

$dcs = @(Get-ADDomainController -Filter * @splat)
$writable = @($dcs | Where-Object { -not $_.IsReadOnly }).Count
$results.Add((Write-AdFinding -Area $area -Check 'Writable domain controllers' -Target $domain.DNSRoot -Status $(if ($writable -ge 2) { 'OK' } else { 'WARN' }) -Detail "$writable" -Fix $(if ($writable -lt 2) { 'Add a second writable DC: with one DC every restore is a full outage.' } else { '' })))

try {
    $failures = @(Get-ADReplicationFailure -Target $domain.DNSRoot -Scope Domain @splat | Where-Object { [int](Get-AdValue $_ 'FailureCount') -gt 0 })
    $results.Add((Write-AdFinding -Area $area -Check 'Replication failures' -Target $domain.DNSRoot -Status $(if ($failures.Count) { 'WARN' } else { 'OK' }) -Detail "$($failures.Count) failing link(s)" -Fix $(if ($failures.Count) { 'An authoritative restore only helps if the restored objects can replicate out: fix replication first.' } else { '' })))
}
catch { $results.Add((Write-AdFinding -Area $area -Check 'Replication failures' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message)) }

if (-not $SkipDcChecks) {
    try { Add-ReadinessRow (& "$PSScriptRoot/Get-AdDsrmPasswordStatus.ps1" -Server $Server) }
    catch { $results.Add((Write-AdFinding -Area $area -Check 'DSRM' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message)) }
}

foreach ($item in @(
        @('Backup location documented', 'Write down where system state backups of each DC are kept and who can reach them when AD is down.'),
        @('Restore tested', 'Restore a DC backup into an isolated network at least once a year and record how long it took.'),
        @('DSRM passwords in a vault', 'Each DC''s DSRM password (or the account it syncs from) must be retrievable without AD.'),
        @('Runbook for ntdsutil', 'Document: boot into DSRM, restore system state, ntdsutil "authoritative restore" "restore subtree <DN>", then import the generated LDIF to restore group membership back-links.')
    )) {
    $results.Add((Write-AdFinding -Area $area -Check $item[0] -Target 'manual check' -Status 'INFO' -Detail 'Cannot be read from AD: confirm yourself.' -Fix $item[1]))
}

$blockers = @($results | Where-Object { $_.Status -eq 'CRITICAL' }).Count
$results.Insert(0, (Write-AdFinding -Area $area -Check 'Authoritative restore readiness' -Target $domain.DNSRoot -Status $(if ($blockers) { 'CRITICAL' } elseif (@($results | Where-Object { $_.Status -in 'WARN', 'UNKNOWN' }).Count) { 'WARN' } else { 'OK' }) -Detail "$blockers blocker(s); see the rows below and the manual items."))

Export-AdReport -InputObject $results -Title 'Authoritative restore readiness' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
