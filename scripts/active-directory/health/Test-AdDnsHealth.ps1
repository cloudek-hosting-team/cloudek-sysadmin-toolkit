<#
.SYNOPSIS
    Checks the DNS records Active Directory depends on: DC locator SRV records, DC host records and
    the per-DC _msdcs CNAME used by replication.

.DESCRIPTION
    Read-only. Resolves, against the default DNS server or each DC's own DNS service:
      _ldap._tcp.dc._msdcs.<domain>, _kerberos._tcp.dc._msdcs.<domain>, _ldap._tcp.pdc._msdcs.<domain>,
      _gc._tcp.<forest>, _kpasswd._tcp.<domain>, _ldap._tcp.<site>._sites.dc._msdcs.<domain>,
      the A record of every DC and <NTDS Settings objectGUID>._msdcs.<forest>.
    It compares the SRV targets with the real DC and GC list: a DC that is missing from a record
    is CRITICAL, a target that is no longer a DC (stale record) is WARN.

.PARAMETER DnsServer
    DNS servers to query. Default: the DNS client settings of this computer.

.PARAMETER QueryEachDc
    Query every DC's DNS service instead (shows zones that do not agree between DCs).

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdDnsHealth.ps1 -QueryEachDc | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: Domain Users. Needs the ActiveDirectory and DnsClient modules (Windows).
    Fix missing records by restarting Netlogon on the DC (it re-registers its records) or running
    "nltest /dsregdns" there, after fixing the DC's DNS client settings.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$DnsServer,
    [switch]$QueryEachDc,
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
$forest = Get-ADForest @splat
$dcs = @(Get-ADDomainController -Filter * @splat)
$gcs = @(Get-ADDomainController -Filter { IsGlobalCatalog -eq $true } -Server $forest.RootDomain)
$dnsName = $domain.DNSRoot
$area = 'Health'

$servers = if ($QueryEachDc) { @($dcs | ForEach-Object { $_.HostName }) } elseif ($DnsServer) { $DnsServer } else { @('') }

function Test-SrvTarget {
    param([string]$Record, [string[]]$Expected, [string]$Via)
    $label = if ($Via) { "via $Via" } else { 'via default DNS' }
    try {
        $answers = @(Resolve-AdDnsRecord -Name $Record -Type SRV -DnsServer $Via | Where-Object { (Get-AdValue $_ 'Type') -eq 'SRV' -or (Get-AdValue $_ 'NameTarget') })
    }
    catch {
        return Write-AdFinding -Area $area -Check "SRV $Record" -Target $label -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'The DNS server did not answer: check it is running and reachable.'
    }
    $targets = @($answers | ForEach-Object { "$(Get-AdValue $_ 'NameTarget')".TrimEnd('.').ToLowerInvariant() } | Sort-Object -Unique)
    $want = @($Expected | ForEach-Object { $_.ToLowerInvariant() })
    $missing = @($want | Where-Object { $targets -notcontains $_ })
    $stale = @($targets | Where-Object { $want -notcontains $_ })
    if ($targets.Count -eq 0) {
        Write-AdFinding -Area $area -Check "SRV $Record" -Target $label -Status 'CRITICAL' -Detail 'No records.' -Fix 'Restart Netlogon on each DC (or run nltest /dsregdns) and check that the zone allows secure dynamic updates.'
    }
    elseif ($missing.Count -gt 0) {
        Write-AdFinding -Area $area -Check "SRV $Record" -Target $label -Status 'CRITICAL' -Detail "Missing: $($missing -join ', ')" -Fix 'On each missing DC: check its DNS client points to AD DNS servers, then restart Netlogon.'
    }
    elseif ($stale.Count -gt 0) {
        Write-AdFinding -Area $area -Check "SRV $Record" -Target $label -Status 'WARN' -Detail "Not a current DC: $($stale -join ', ')" -Fix 'Remove stale records left by removed DCs (and run metadata cleanup if the DC still appears in AD).'
    }
    else {
        Write-AdFinding -Area $area -Check "SRV $Record" -Target $label -Status 'OK' -Detail "$($targets.Count) target(s)"
    }
}

$results = foreach ($via in $servers) {
    $allDcs = @($dcs | ForEach-Object { $_.HostName })
    Test-SrvTarget -Record "_ldap._tcp.dc._msdcs.$dnsName" -Expected $allDcs -Via $via
    Test-SrvTarget -Record "_kerberos._tcp.dc._msdcs.$dnsName" -Expected @($dcs | Where-Object { -not $_.IsReadOnly } | ForEach-Object { $_.HostName }) -Via $via
    Test-SrvTarget -Record "_kpasswd._tcp.$dnsName" -Expected @($dcs | Where-Object { -not $_.IsReadOnly } | ForEach-Object { $_.HostName }) -Via $via
    Test-SrvTarget -Record "_ldap._tcp.pdc._msdcs.$dnsName" -Expected @($domain.PDCEmulator) -Via $via
    Test-SrvTarget -Record "_gc._tcp.$($forest.RootDomain)" -Expected @($gcs | ForEach-Object { $_.HostName }) -Via $via
    foreach ($site in @($dcs | Group-Object Site)) {
        Test-SrvTarget -Record "_ldap._tcp.$($site.Name)._sites.dc._msdcs.$dnsName" -Expected @($site.Group | ForEach-Object { $_.HostName }) -Via $via
    }
    foreach ($dc in $dcs) {
        $label = if ($via) { "via $via" } else { 'via default DNS' }
        try {
            $a = @(Resolve-AdDnsRecord -Name $dc.HostName -Type A -DnsServer $via | Where-Object { Get-AdValue $_ 'IPAddress' })
            $ips = @($a | ForEach-Object { "$(Get-AdValue $_ 'IPAddress')" })
            if ($ips.Count -eq 0) { Write-AdFinding -Area $area -Check 'DC host record' -Target "$($dc.HostName) $label" -Status 'CRITICAL' -Detail 'No A record.' -Fix 'Register the DC: ipconfig /registerdns on the DC, and check dynamic updates on the zone.' }
            elseif ($dc.IPv4Address -and $ips -notcontains "$($dc.IPv4Address)") { Write-AdFinding -Area $area -Check 'DC host record' -Target "$($dc.HostName) $label" -Status 'WARN' -Detail "DNS $($ips -join ', ') vs AD $($dc.IPv4Address)" -Fix 'Remove stale A records for old addresses (for example a backup or iSCSI NIC registering in DNS).' }
            else { Write-AdFinding -Area $area -Check 'DC host record' -Target "$($dc.HostName) $label" -Status 'OK' -Detail ($ips -join ', ') }
        }
        catch { Write-AdFinding -Area $area -Check 'DC host record' -Target "$($dc.HostName) $label" -Status 'UNKNOWN' -Detail $_.Exception.Message }

        try {
            $ntds = Get-ADObject -Identity $dc.NTDSSettingsObjectDN -Properties objectGUID -Server $dc.HostName
            $cname = "$($ntds.objectGUID)._msdcs.$($forest.RootDomain)"
            $answer = @(Resolve-AdDnsRecord -Name $cname -Type CNAME -DnsServer $via)
            if ($answer.Count -gt 0) { Write-AdFinding -Area $area -Check 'DC _msdcs CNAME' -Target "$($dc.HostName) $label" -Status 'OK' -Detail $cname }
            else { Write-AdFinding -Area $area -Check 'DC _msdcs CNAME' -Target "$($dc.HostName) $label" -Status 'CRITICAL' -Detail "$cname not found" -Fix 'Replication partners find the DC through this record: restart Netlogon on the DC and check the _msdcs zone replicates forest-wide.' }
        }
        catch { Write-AdFinding -Area $area -Check 'DC _msdcs CNAME' -Target "$($dc.HostName) $label" -Status 'UNKNOWN' -Detail $_.Exception.Message }
    }
}

Export-AdReport -InputObject $results -Title 'AD DNS health' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
