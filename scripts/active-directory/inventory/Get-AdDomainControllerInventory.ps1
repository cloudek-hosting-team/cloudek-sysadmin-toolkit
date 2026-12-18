<#
.SYNOPSIS
    Inventory of every domain controller in the forest: site, IP, operating system and support
    status, Global Catalog, read-only, FSMO roles.

.DESCRIPTION
    Read-only. One row per DC. Status comes from the operating system's Microsoft end of extended
    support date: CRITICAL when past, WARN within 365 days, OK otherwise, UNKNOWN when the version
    is not recognised.

.PARAMETER Scope
    Forest (default) or Domain.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDomainControllerInventory.ps1 | Format-Table Name, Domain, Site, OperatingSystem, SupportEnds, Status

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Lifecycle dates are built in; confirm on https://learn.microsoft.com/lifecycle/.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateSet('Forest', 'Domain')]
    [string]$Scope = 'Forest',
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
$domains = if ($Scope -eq 'Forest') { @($forest.Domains) } else { @((Get-ADDomain @splat).DNSRoot) }

$results = foreach ($domainName in $domains) {
    try { $dcs = @(Get-ADDomainController -Filter * -Server $domainName) }
    catch {
        Write-AdFinding -Area 'Inventory' -Check 'Domain controllers' -Target $domainName -Status 'UNKNOWN' -Detail $_.Exception.Message
        continue
    }
    foreach ($dc in $dcs) {
        $life = Get-AdOsLifecycle -OperatingSystem "$($dc.OperatingSystem)"
        [pscustomobject]@{
            Name            = $dc.HostName
            Domain          = $domainName
            Site            = $dc.Site
            IPv4Address     = $dc.IPv4Address
            OperatingSystem = "$($dc.OperatingSystem) $(Get-AdValue $dc 'OperatingSystemVersion')".Trim()
            GlobalCatalog   = $dc.IsGlobalCatalog
            ReadOnly        = $dc.IsReadOnly
            FsmoRoles       = (@(Get-AdValue $dc 'OperationMasterRoles') -join ', ')
            SupportEnds     = $life.SupportEnds
            Status          = $life.Status
            Fix             = $(switch ($life.Status) { 'CRITICAL' { 'Out of support: replace this DC (promote a new one, move roles, demote).' } 'WARN' { 'Support ends within a year: plan the replacement.' } default { '' } })
        }
    }
}

Export-AdReport -InputObject $results -Title 'Domain controller inventory' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
