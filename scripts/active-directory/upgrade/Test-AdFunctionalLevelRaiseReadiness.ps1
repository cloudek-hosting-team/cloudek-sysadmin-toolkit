<#
.SYNOPSIS
    Checks whether the domain or forest functional level can safely be raised to a target level.

.DESCRIPTION
    Read-only. It never raises anything. Checks:
      - every DC in scope runs at least the target release (domain: DCs of this domain; forest:
        every DC in the forest, and every domain already at the target level) - CRITICAL if not;
      - no current replication failures - CRITICAL if any;
      - the target is higher than the current level - INFO if it already is;
      - a reminder that raising is effectively one-way (rollback is limited and needs care).
    Windows Server 2019 and 2022 did not add levels: valid targets are 2008R2, 2012, 2012R2, 2016
    and 2025.

.PARAMETER Scope
    Domain or Forest.

.PARAMETER Level
    Target level: 2008R2, 2012, 2012R2, 2016 or 2025.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdFunctionalLevelRaiseReadiness.ps1 -Scope Domain -Level 2016

.NOTES
    Minimum rights: Domain Users (read). Raising needs Domain Admins (domain) or Enterprise Admins
    (forest): Set-ADDomainMode / Set-ADForestMode, after a system state backup.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Domain', 'Forest')]
    [string]$Scope,
    [Parameter(Mandatory)]
    [ValidateSet('2008R2', '2012', '2012R2', '2016', '2025')]
    [string]$Level,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$rank = @{ '2008R2' = 4; '2012' = 5; '2012R2' = 6; '2016' = 7; '2025' = 10 }
function Get-OsRank([string]$Os) { switch -Regex ($Os) { '2025' { 10 } '2022|2019|2016' { 7 } '2012 R2' { 6 } '2012' { 5 } '2008 R2' { 4 } '2008' { 3 } default { 0 } } }
function Get-ModeRank([string]$Mode) { switch -Regex ($Mode) { '2025' { 10 } '2016' { 7 } '2012R2' { 6 } '2012' { 5 } '2008R2' { 4 } '2008' { 3 } default { 0 } } }

$splat = Get-AdServerSplat -Server $Server
$forest = Get-ADForest @splat
$domain = Get-ADDomain @splat
$area = 'Upgrade'
$want = $rank[$Level]
$results = [System.Collections.Generic.List[object]]::new()

$current = if ($Scope -eq 'Domain') { "$($domain.DomainMode)" } else { "$($forest.ForestMode)" }
if ((Get-ModeRank $current) -ge $want) {
    $results.Add((Write-AdFinding -Area $area -Check 'Current level' -Target $Scope -Status 'INFO' -Detail "$current is already at or above $Level."))
}

$domainNames = if ($Scope -eq 'Domain') { @($domain.DNSRoot) } else { @($forest.Domains) }
foreach ($name in $domainNames) {
    try { $dcs = @(Get-ADDomainController -Filter * -Server $name) }
    catch { $results.Add((Write-AdFinding -Area $area -Check 'Domain controllers' -Target $name -Status 'UNKNOWN' -Detail $_.Exception.Message)); continue }
    foreach ($dc in $dcs) {
        $ok = (Get-OsRank "$($dc.OperatingSystem)") -ge $want
        if (-not $ok) { $results.Add((Write-AdFinding -Area $area -Check 'DC operating system' -Target $dc.HostName -Status 'CRITICAL' -Detail "$($dc.OperatingSystem)" -Fix "Upgrade or demote this DC: every DC in scope must run Windows Server $Level or later.")) }
    }
    if ($Scope -eq 'Forest') {
        $mode = "$((Get-ADDomain -Identity $name -Server $name).DomainMode)"
        if ((Get-ModeRank $mode) -lt $want) { $results.Add((Write-AdFinding -Area $area -Check 'Domain level below target' -Target $name -Status 'CRITICAL' -Detail $mode -Fix 'Raise every domain to the target level before the forest.')) }
    }
}

try {
    $target = if ($Scope -eq 'Forest') { $forest.Name } else { $domain.DNSRoot }
    $failures = @(Get-ADReplicationFailure -Target $target -Scope $Scope @splat | Where-Object { [int](Get-AdValue $_ 'FailureCount') -gt 0 })
    $results.Add((Write-AdFinding -Area $area -Check 'Replication failures' -Target $target -Status $(if ($failures.Count) { 'CRITICAL' } else { 'OK' }) -Detail "$($failures.Count) failing link(s)" -Fix $(if ($failures.Count) { 'Fix replication first so every DC sees the change.' } else { '' })))
}
catch { $results.Add((Write-AdFinding -Area $area -Check 'Replication failures' -Target $Scope -Status 'UNKNOWN' -Detail $_.Exception.Message)) }

$results.Add((Write-AdFinding -Area $area -Check 'Rollback' -Target $Scope -Status 'INFO' -Detail 'Raising is effectively one-way; take a system state backup of two DCs first and confirm applications support the new level.'))
$blockers = @($results | Where-Object { $_.Status -in 'CRITICAL', 'UNKNOWN' }).Count
$results.Insert(0, (Write-AdFinding -Area $area -Check "Ready to raise $Scope level to $Level" -Target $(if ($Scope -eq 'Forest') { $forest.Name } else { $domain.DNSRoot }) -Status $(if ($blockers) { 'CRITICAL' } else { 'OK' }) -Detail $(if ($blockers) { "$blockers blocker(s) or unknown(s) below" } else { 'No blockers found.' })))

Export-AdReport -InputObject $results -Title "Functional level raise readiness ($Scope $Level)" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
