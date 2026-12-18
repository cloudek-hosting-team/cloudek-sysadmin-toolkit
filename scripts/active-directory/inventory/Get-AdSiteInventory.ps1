<#
.SYNOPSIS
    Inventory of AD sites, their subnets and domain controllers, and every site link with its cost,
    replication interval and change notification setting.

.DESCRIPTION
    Read-only. Outputs one row per site (Type = Site) and one per site link (Type = SiteLink).
    For gaps and verdicts run health/Test-AdSiteCoverage.ps1.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdSiteInventory.ps1 | Where-Object Type -eq 'SiteLink'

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
$forestName = (Get-ADForest @splat).Name
$sites = @(Get-ADReplicationSite -Filter * @splat)
$subnets = @(Get-ADReplicationSubnet -Filter * @splat)
$links = @(Get-ADReplicationSiteLink -Filter * -Properties Options @splat)
$dcs = @(Get-ADDomainController -Filter * -Server $forestName)

$results = @(
    foreach ($site in $sites) {
        [pscustomobject]@{
            Type        = 'Site'
            Name        = $site.Name
            Subnets     = (@($subnets | Where-Object { $_.Site -eq $site.DistinguishedName } | ForEach-Object { $_.Name }) -join ', ')
            Members     = (@($dcs | Where-Object { $_.Site -eq $site.Name } | ForEach-Object { $_.HostName }) -join ', ')
            Cost        = $null
            IntervalMin = $null
            Notes       = "$(Get-AdValue $site 'Description')"
        }
    }
    foreach ($link in $links) {
        $options = [int](Get-AdValue $link 'Options')
        [pscustomobject]@{
            Type        = 'SiteLink'
            Name        = $link.Name
            Subnets     = ''
            Members     = (@($link.SitesIncluded | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', ')
            Cost        = $link.Cost
            IntervalMin = $link.ReplicationFrequencyInMinutes
            Notes       = $(if ($options -band 1) { 'change notification on' } else { '' })
        }
    }
)

Export-AdReport -InputObject $results -Title 'Sites, subnets and site links' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
