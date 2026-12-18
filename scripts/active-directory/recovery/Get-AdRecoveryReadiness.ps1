<#
.SYNOPSIS
    Forest recovery readiness report: the facts you need on paper before Active Directory is down,
    with a verdict for each.

.DESCRIPTION
    Read-only. Covers the whole forest:
      - forest and domain functional levels, FSMO role holders (write them down);
      - every DC with site, Global Catalog, read-only and operating system;
      - per domain: at least two writable DCs (WARN otherwise), krbtgt password age (WARN above
        -KrbtgtMaxAgeDays) and age of the last backup of the domain partition (CRITICAL if never
        or older than half the tombstone lifetime, WARN above 7 days);
      - AD Recycle Bin (WARN when off) and tombstone lifetime.
    Print it or save the HTML somewhere you can open without AD. Microsoft's "Active Directory
    Forest Recovery Guide" on Microsoft Learn describes the recovery itself.
    Background: https://www.cloudekhosting.com/blog/active-directory-recovery-after-compromise.html

.PARAMETER KrbtgtMaxAgeDays
    Flag a krbtgt password older than this. Default 180.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdRecoveryReadiness.ps1 -HtmlReport .\forest-recovery-facts.html

.NOTES
    Minimum rights: Domain Users (read) in every domain of the forest. Needs the ActiveDirectory
    module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed AD cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$KrbtgtMaxAgeDays = 180,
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
$area = 'Recovery'
$results = [System.Collections.Generic.List[object]]::new()
function Add-Fact([string]$Check, [string]$Target, $Detail, [string]$Status = 'INFO', [string]$Fix = '') { $results.Add((Write-AdFinding -Area $area -Check $Check -Target $Target -Status $Status -Detail "$Detail" -Fix $Fix)) }

Add-Fact 'Forest functional level' $forest.Name $forest.ForestMode
Add-Fact 'Schema master' $forest.Name $forest.SchemaMaster
Add-Fact 'Domain naming master' $forest.Name $forest.DomainNamingMaster

$tsl = 60
try {
    $config = (Get-ADRootDSE @splat).configurationNamingContext
    $service = Get-ADObject -Identity "CN=Directory Service,CN=Windows NT,CN=Services,$config" -Properties tombstoneLifetime @splat
    if (Get-AdValue $service 'tombstoneLifetime') { $tsl = [int]$service.tombstoneLifetime; Add-Fact 'Tombstone lifetime (days)' $forest.Name $tsl }
    else { Add-Fact 'Tombstone lifetime (days)' $forest.Name 'not set (60 days applies)' 'WARN' 'Backups older than 60 days cannot be restored; consider 180.' }
}
catch { Add-Fact 'Tombstone lifetime (days)' $forest.Name $_.Exception.Message 'UNKNOWN' }

try {
    $on = @((Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' @splat).EnabledScopes).Count -gt 0
    Add-Fact 'AD Recycle Bin enabled' $forest.Name $on $(if ($on) { 'OK' } else { 'WARN' }) $(if (-not $on) { 'Enable the Recycle Bin so deletions can be undone without a restore.' } else { '' })
}
catch { Add-Fact 'AD Recycle Bin enabled' $forest.Name $_.Exception.Message 'UNKNOWN' }

foreach ($domainName in @($forest.Domains)) {
    $domainSplat = @{ Server = $domainName }
    if ($Server -and $domainName -eq (Get-ADDomain @splat).DNSRoot) { $domainSplat = $splat }
    try { $domain = Get-ADDomain @domainSplat }
    catch { Add-Fact 'Domain' $domainName $_.Exception.Message 'UNKNOWN'; continue }
    Add-Fact 'Domain functional level' $domainName $domain.DomainMode
    Add-Fact 'PDC emulator' $domainName $domain.PDCEmulator
    Add-Fact 'RID master' $domainName $domain.RIDMaster
    Add-Fact 'Infrastructure master' $domainName $domain.InfrastructureMaster

    $dcs = @(Get-ADDomainController -Filter * @domainSplat)
    foreach ($dc in $dcs) {
        Add-Fact 'Domain controller' $domainName ('{0} | site {1} | GC {2} | read-only {3} | {4}' -f $dc.HostName, $dc.Site, $dc.IsGlobalCatalog, $dc.IsReadOnly, $dc.OperatingSystem)
    }
    $writable = @($dcs | Where-Object { -not $_.IsReadOnly }).Count
    Add-Fact 'Writable domain controllers' $domainName $writable $(if ($writable -ge 2) { 'OK' } else { 'WARN' }) $(if ($writable -lt 2) { 'Run at least two writable DCs per domain.' } else { '' })

    try {
        $krbtgt = Get-ADUser -Identity krbtgt -Properties PasswordLastSet @domainSplat
        $age = Get-AdDaysSince (Get-AdValue $krbtgt 'PasswordLastSet')
        if ($null -eq $age) { Add-Fact 'krbtgt password age (days)' $domainName 'not readable' 'UNKNOWN' }
        else { Add-Fact 'krbtgt password age (days)' $domainName $age $(if ($age -le $KrbtgtMaxAgeDays) { 'OK' } else { 'WARN' }) $(if ($age -gt $KrbtgtMaxAgeDays) { 'Practise the krbtgt reset (twice, with replication in between); forest recovery includes it.' } else { '' }) }
    }
    catch { Add-Fact 'krbtgt password age (days)' $domainName $_.Exception.Message 'UNKNOWN' }

    try {
        $meta = Get-ADReplicationAttributeMetadata -Object $domain.DistinguishedName -Server $domain.PDCEmulator -Properties dSASignature | Where-Object { (Get-AdValue $_ 'AttributeName') -eq 'dSASignature' } | Select-Object -First 1
        $when = Get-AdValue $meta 'LastOriginatingChangeTime'
        $days = if ($when -and ([datetime]$when).Year -gt 1601) { [int]((Get-Date) - [datetime]$when).TotalDays } else { $null }
        $status = if ($null -eq $days -or $days -gt ($tsl / 2)) { 'CRITICAL' } elseif ($days -gt 7) { 'WARN' } else { 'OK' }
        Add-Fact 'Last backup of domain partition' $domainName $(if ($null -eq $days) { 'never' } else { "$days day(s) ago" }) $status $(if ($status -ne 'OK') { 'Back up the system state of two DCs per domain daily and keep copies offline.' } else { '' })
    }
    catch { Add-Fact 'Last backup of domain partition' $domainName $_.Exception.Message 'UNKNOWN' }
}

Export-AdReport -InputObject $results -Title 'Forest recovery readiness' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
