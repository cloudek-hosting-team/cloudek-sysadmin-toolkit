<#
.SYNOPSIS
    Checks what would break if a domain controller were demoted: FSMO roles, last GC or DC in a
    site, DNS, certificate authority and replication partners that depend on it.

.DESCRIPTION
    Read-only. Before Uninstall-ADDSDomainController it reports:
      CRITICAL  the DC holds FSMO roles (move them first); it is the last DC of the domain;
                it hosts an enterprise CA (the CA must be migrated first);
      WARN      it is the only DC or only Global Catalog in its site; it is a DNS server listed
                in the domain's NS records (clients and DCs may point to it); other DCs replicate
                inbound only from it for some partition; it has replication failures (a dirty
                demotion may need metadata cleanup);
      INFO      operating system and site.

.PARAMETER ComputerName
    Host name of the DC you plan to demote.

.PARAMETER Server
    Domain controller or domain to query (use a different DC than the one being demoted).

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdDcDemotionReadiness.ps1 -ComputerName dc03.example.local

.NOTES
    Minimum rights: Domain Users (read); the CA and DNS checks are directory and DNS lookups only.
    Also check DHCP options, applications and devices that use this DC's IP address directly.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$ComputerName,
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
$area = 'Upgrade'
$dcs = @(Get-ADDomainController -Filter * @splat)
$dc = $dcs | Where-Object { $_.HostName -eq $ComputerName -or $_.Name -eq $ComputerName } | Select-Object -First 1
if (-not $dc) { throw "Domain controller '$ComputerName' not found in $($domain.DNSRoot)." }
$name = $dc.HostName
$results = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Check, [string]$Status, $Detail, [string]$Fix = '') { $results.Add((Write-AdFinding -Area $area -Check $Check -Target $name -Status $Status -Detail "$Detail" -Fix $Fix)) }

Add-Check 'Site and OS' 'INFO' "$($dc.Site); $($dc.OperatingSystem)"
$roles = @(Get-AdValue $dc 'OperationMasterRoles' | Where-Object { $_ })
Add-Check 'FSMO roles' $(if ($roles.Count) { 'CRITICAL' } else { 'OK' }) $(if ($roles.Count) { $roles -join ', ' } else { 'none' }) $(if ($roles.Count) { 'Move the roles first: Move-ADDirectoryServerOperationMasterRole -Identity <other DC> -OperationMasterRole <role>.' } else { '' })
Add-Check 'Last DC in domain' $(if ($dcs.Count -le 1) { 'CRITICAL' } else { 'OK' }) "$($dcs.Count) DC(s)" $(if ($dcs.Count -le 1) { 'Demoting the last DC removes the domain.' } else { '' })

$siteDcs = @($dcs | Where-Object { $_.Site -eq $dc.Site })
Add-Check 'Other DCs in site' $(if ($siteDcs.Count -le 1) { 'WARN' } else { 'OK' }) "$($siteDcs.Count - 1) other DC(s) in $($dc.Site)" $(if ($siteDcs.Count -le 1) { 'Clients in this site will authenticate across the WAN.' } else { '' })
if ($dc.IsGlobalCatalog) {
    $siteGcs = @($siteDcs | Where-Object { $_.IsGlobalCatalog })
    Add-Check 'Other GCs in site' $(if ($siteGcs.Count -le 1) { 'WARN' } else { 'OK' }) "$($siteGcs.Count - 1) other GC(s)" $(if ($siteGcs.Count -le 1) { 'Make another DC in the site a Global Catalog first.' } else { '' })
}

try {
    $ns = @(Resolve-AdDnsRecord -Name $domain.DNSRoot -Type NS | ForEach-Object { "$(Get-AdValue $_ 'NameHost')".TrimEnd('.').ToLowerInvariant() })
    $isNs = $ns -contains $name.ToLowerInvariant()
    Add-Check 'Listed as DNS name server' $(if ($isNs) { 'WARN' } else { 'OK' }) $(if ($isNs) { 'yes' } else { 'no' }) $(if ($isNs) { 'Repoint DHCP scopes, static servers and other DCs'' DNS client settings away from this DC before demotion.' } else { '' })
}
catch { Add-Check 'Listed as DNS name server' 'UNKNOWN' $_.Exception.Message }

try {
    $config = (Get-ADRootDSE @splat).configurationNamingContext
    $cas = @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$config" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName @splat | Where-Object { "$(Get-AdValue $_ 'dNSHostName')" -eq $name })
    Add-Check 'Enterprise CA on this DC' $(if ($cas.Count) { 'CRITICAL' } else { 'OK' }) $(if ($cas.Count) { ($cas | ForEach-Object { $_.Name }) -join ', ' } else { 'none' }) $(if ($cas.Count) { 'Migrate the CA to another server before demoting.' } else { '' })
}
catch { Add-Check 'Enterprise CA on this DC' 'UNKNOWN' $_.Exception.Message }

try {
    $links = @(Get-ADReplicationPartnerMetadata -Target * -Scope Domain -PartnerType Inbound @splat)
    $dependent = @()
    foreach ($group in ($links | Group-Object Server, Partition)) {
        $partners = @($group.Group | ForEach-Object { if ("$(Get-AdValue $_ 'Partner')" -match '^CN=NTDS Settings,CN=(?<n>[^,]+),') { $Matches['n'] } })
        if ($partners.Count -eq 1 -and $partners[0] -eq $dc.Name) { $dependent += "$(@($group.Group)[0].Server)" }
    }
    $dependent = @($dependent | Sort-Object -Unique)
    Add-Check 'DCs that replicate only from it' $(if ($dependent.Count) { 'WARN' } else { 'OK' }) $(if ($dependent.Count) { $dependent -join ', ' } else { 'none' }) $(if ($dependent.Count) { 'The KCC will build new connections, but check those DCs replicate after demotion.' } else { '' })
    $own = @($links | Where-Object { $_.Server -eq $name -and [int](Get-AdValue $_ 'LastReplicationResult') -ne 0 })
    Add-Check 'Its own replication' $(if ($own.Count) { 'WARN' } else { 'OK' }) "$($own.Count) failing inbound link(s)" $(if ($own.Count) { 'A DC that cannot replicate may lose recent changes on demotion; fix it or plan a forced removal and metadata cleanup.' } else { '' })
}
catch { Add-Check 'Replication dependencies' 'UNKNOWN' $_.Exception.Message }

Export-AdReport -InputObject $results -Title "DC demotion readiness: $name" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
