<#
.SYNOPSIS
    Finds gaps in the AD site design: sites without DCs or GCs, sites without subnets, subnets
    without a site, sites not in any site link, and clients logging on from unknown subnets.

.DESCRIPTION
    Read-only. A computer whose IP is not in any AD subnet picks a DC at random, which causes slow
    logons and cross-WAN traffic. Verdicts:
      - CRITICAL: a site in no site link (it cannot replicate), a site with DCs but no Global Catalog
        where universal group membership caching is also off is reported as WARN;
      - WARN: subnet without a site, site without subnets, site link with only one site;
      - INFO: site without a DC (normal for small offices when site coverage is planned).
    With -ScanNetlogonLog it also reads \\<dc>\admin$\debug\netlogon.log for NO_CLIENT_SITE
    entries and lists the client IPs that are not covered by any subnet.

.PARAMETER ScanNetlogonLog
    Also read each DC's netlogon.log (needs admin rights on the DCs).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdSiteCoverage.ps1 -ScanNetlogonLog | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: Domain Users (read). -ScanNetlogonLog needs local admin on the DCs.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$ScanNetlogonLog,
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
$sites = @(Get-ADReplicationSite -Filter * -Properties Options, UniversalGroupCachingEnabled @splat)
$subnets = @(Get-ADReplicationSubnet -Filter * @splat)
$links = @(Get-ADReplicationSiteLink -Filter * @splat)
$forestName = (Get-ADForest @splat).Name
$dcs = @(Get-ADDomainController -Filter * -Server $forestName)

$results = [System.Collections.Generic.List[object]]::new()
foreach ($site in $sites) {
    $siteDcs = @($dcs | Where-Object { $_.Site -eq $site.Name })
    $siteSubnets = @($subnets | Where-Object { $_.Site -eq $site.DistinguishedName })
    $inLinks = @($links | Where-Object { @($_.SitesIncluded) -contains $site.DistinguishedName })

    if ($inLinks.Count -eq 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'Site in a site link' -Target $site.Name -Status 'CRITICAL' -Detail 'Not in any site link.' -Fix 'Add the site to a site link, otherwise its DCs cannot replicate with other sites.'))
    }
    else {
        $results.Add((Write-AdFinding -Area $area -Check 'Site in a site link' -Target $site.Name -Status 'OK' -Detail (($inLinks | ForEach-Object { $_.Name }) -join ', ')))
    }

    if ($siteDcs.Count -eq 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'Domain controllers in site' -Target $site.Name -Status 'INFO' -Detail 'No DC; clients use the closest site by link cost.' -Fix 'Fine for small offices; make sure site link costs send them to the right hub.'))
    }
    else {
        $gcCount = @($siteDcs | Where-Object { $_.IsGlobalCatalog }).Count
        $results.Add((Write-AdFinding -Area $area -Check 'Domain controllers in site' -Target $site.Name -Status $(if ($siteDcs.Count -eq 1) { 'INFO' } else { 'OK' }) -Detail "$($siteDcs.Count) DC(s), $gcCount GC(s)"))
        if ($gcCount -eq 0 -and -not (Get-AdValue $site 'UniversalGroupCachingEnabled')) {
            $results.Add((Write-AdFinding -Area $area -Check 'Global Catalog in site' -Target $site.Name -Status 'WARN' -Detail 'DCs but no GC and no universal group membership caching.' -Fix 'Make a DC in this site a GC, or enable universal group membership caching for the site.'))
        }
    }

    if ($siteSubnets.Count -eq 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'Subnets in site' -Target $site.Name -Status 'WARN' -Detail 'No subnets.' -Fix 'Add the IP ranges used at this location, or remove the site if it is no longer used.'))
    }
}

foreach ($subnet in $subnets) {
    if (-not (Get-AdValue $subnet 'Site')) {
        $results.Add((Write-AdFinding -Area $area -Check 'Subnet has a site' -Target $subnet.Name -Status 'WARN' -Detail 'Not linked to a site.' -Fix 'Link the subnet to the site of that location (Set-ADReplicationSubnet -Site).'))
    }
}

foreach ($link in $links) {
    if (@($link.SitesIncluded).Count -lt 2) {
        $results.Add((Write-AdFinding -Area $area -Check 'Site link has two or more sites' -Target $link.Name -Status 'WARN' -Detail "$(@($link.SitesIncluded).Count) site(s)" -Fix 'A link with one site does nothing: add the partner site or delete the link.'))
    }
}

if ($ScanNetlogonLog) {
    foreach ($dc in $dcs) {
        $path = "\\$($dc.HostName)\admin$\debug\netlogon.log"
        try {
            $lines = @(Get-Content -LiteralPath $path -Tail 5000 -ErrorAction Stop | Where-Object { $_ -match 'NO_CLIENT_SITE:\s+\S+\s+(?<ip>[0-9a-fA-F\.:]+)' })
            $ips = @($lines | ForEach-Object { if ($_ -match 'NO_CLIENT_SITE:\s+\S+\s+(?<ip>[0-9a-fA-F\.:]+)') { $Matches['ip'] } } | Sort-Object -Unique)
            if ($ips.Count -gt 0) {
                $results.Add((Write-AdFinding -Area $area -Check 'Clients from unknown subnets' -Target $dc.HostName -Status 'WARN' -Detail ("$($ips.Count) IP(s): " + (($ips | Select-Object -First 20) -join ', ')) -Fix 'Create AD subnets for these ranges and link them to the right site.'))
            }
            else {
                $results.Add((Write-AdFinding -Area $area -Check 'Clients from unknown subnets' -Target $dc.HostName -Status 'OK' -Detail 'No NO_CLIENT_SITE entries in the last 5000 lines.'))
            }
        }
        catch {
            $results.Add((Write-AdFinding -Area $area -Check 'Clients from unknown subnets' -Target $dc.HostName -Status 'UNKNOWN' -Detail $_.Exception.Message))
        }
    }
}

Export-AdReport -InputObject $results -Title 'AD site and subnet coverage' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
