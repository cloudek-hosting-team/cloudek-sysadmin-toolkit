<#
.SYNOPSIS
    Reports the forest and domain functional levels, the lowest DC operating system, and how far the
    levels could be raised.

.DESCRIPTION
    Read-only. Verdicts:
      CRITICAL  domain or forest level below Windows Server 2008 (no DFSR SYSVOL, no AES for
                Kerberos, no fine-grained password policies);
      WARN      level below Windows Server 2016: a Windows Server 2025 DC cannot be promoted until
                both the domain and the forest are at 2016 (Microsoft Learn);
      INFO      the DCs would allow a higher level than the current one.
    Windows Server 2019 and 2022 did not add functional levels; the next level after 2016 is 2025,
    which needs every DC (domain) or every DC in the forest (forest) on Windows Server 2025.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdFunctionalLevel.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Raising a level is a one-way change in practice: run Test-AdFunctionalLevelRaiseReadiness.ps1 first.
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
$forest = Get-ADForest @splat
$domain = Get-ADDomain @splat
$area = 'Best practice'

function Get-LevelRank([string]$Mode) {
    switch -Regex ($Mode) {
        '2025' { 10 } '2016' { 7 } '2012R2' { 6 } '2012' { 5 } '2008R2' { 4 } '2008' { 3 } '2003' { 2 } default { 0 }
    }
}
function Get-OsRank([string]$Os) {
    switch -Regex ($Os) {
        '2025' { 10 } '2022|2019|2016' { 7 } '2012 R2' { 6 } '2012' { 5 } '2008 R2' { 4 } '2008' { 3 } '2003' { 2 } default { 0 }
    }
}
$rankName = @{ 10 = 'Windows Server 2025'; 7 = 'Windows Server 2016'; 6 = 'Windows Server 2012 R2'; 5 = 'Windows Server 2012'; 4 = 'Windows Server 2008 R2'; 3 = 'Windows Server 2008'; 2 = 'Windows Server 2003'; 0 = 'Windows 2000' }

$domainDcs = @(Get-ADDomainController -Filter * @splat)
$forestDcs = @()
foreach ($name in $forest.Domains) {
    try { $forestDcs += @(Get-ADDomainController -Filter * -Server $name) } catch { Write-Verbose "DCs of $name not readable." }
}
if ($forestDcs.Count -eq 0) { $forestDcs = $domainDcs }

$results = foreach ($scope in 'Domain', 'Forest') {
    $mode = if ($scope -eq 'Domain') { "$($domain.DomainMode)" } else { "$($forest.ForestMode)" }
    $dcs = if ($scope -eq 'Domain') { $domainDcs } else { $forestDcs }
    $current = Get-LevelRank $mode
    $lowestOs = ($dcs | ForEach-Object { Get-OsRank "$($_.OperatingSystem)" } | Measure-Object -Minimum).Minimum
    $status = if ($current -lt 3) { 'CRITICAL' } elseif ($current -lt 7) { 'WARN' } elseif ($lowestOs -gt $current) { 'INFO' } else { 'OK' }
    $fix = switch ($status) {
        'CRITICAL' { 'Replace DCs older than 2008, migrate SYSVOL to DFSR, then raise the level.' }
        'WARN' { "Raise to Windows Server 2016 once every DC runs 2016 or later (lowest DC now: $($rankName[[int]$lowestOs]))." }
        'INFO' { "All DCs allow $($rankName[[int]$lowestOs]); raise when ready." }
        default { '' }
    }
    Write-AdFinding -Area $area -Check "$scope functional level" -Target $(if ($scope -eq 'Domain') { $domain.DNSRoot } else { $forest.Name }) -Status $status -Detail "$mode; lowest DC OS level: $($rankName[[int]$lowestOs])" -Fix $fix
}

Export-AdReport -InputObject $results -Title 'Functional levels' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
