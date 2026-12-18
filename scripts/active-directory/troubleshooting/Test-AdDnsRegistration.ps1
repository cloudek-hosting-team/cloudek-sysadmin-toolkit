<#
.SYNOPSIS
    Checks that computers, and especially domain controllers, are correctly registered in DNS.

.DESCRIPTION
    Read-only.
    Domain controllers: reads the records the DC wants registered from
    \\<dc>\admin$\System32\config\netlogon.dns and resolves each one (SRV, A, CNAME) against the
    DNS server given (default: the DC itself). Missing records are CRITICAL.
    Other computers: resolves the DNS host name (A) and the reverse (PTR) of each address.
    No A record is CRITICAL; several A records or a missing / mismatched PTR is WARN.

.PARAMETER ComputerName
    Computers to check. Default: every domain controller.

.PARAMETER DnsServer
    DNS server to ask. Default: each DC itself for DCs, the local resolver for other computers.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdDnsRegistration.ps1

.EXAMPLE
    .\Test-AdDnsRegistration.ps1 -ComputerName srv01 -DnsServer 10.0.0.10

.NOTES
    Minimum rights: Domain Users; reading netlogon.dns needs local admin on the DC.
    Re-register: on a DC restart Netlogon or run "nltest /dsregdns"; on any computer
    "ipconfig /registerdns".
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$DnsServer,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$dcNames = @(Get-ADDomainController -Filter * @splat | ForEach-Object { $_.HostName.ToLowerInvariant() })
$domainName = (Get-ADDomain @splat).DNSRoot
if (-not $ComputerName) { $ComputerName = $dcNames }
$area = 'Troubleshooting'

$results = foreach ($computer in $ComputerName) {
    $fqdn = if ($computer -like '*.*') { $computer.ToLowerInvariant() } else { "$computer.$domainName".ToLowerInvariant() }
    if ($dcNames -contains $fqdn) {
        $via = if ($DnsServer) { $DnsServer } else { $fqdn }
        try { $lines = @(Get-Content -LiteralPath "\\$fqdn\admin$\System32\config\netlogon.dns" -ErrorAction Stop | Where-Object { $_.Trim() }) }
        catch {
            Write-AdFinding -Area $area -Check 'netlogon.dns' -Target $fqdn -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'Needs admin rights on the DC (admin$ share).'
            continue
        }
        $missing = @()
        foreach ($line in $lines) {
            $parts = $line -split '\s+'
            if ($parts.Count -lt 5) { continue }
            $name = $parts[0].TrimEnd('.')
            $type = $parts[3]
            if ($type -notin 'SRV', 'A', 'CNAME', 'AAAA') { continue }
            $expected = $parts[-1].TrimEnd('.').ToLowerInvariant()
            try {
                $answers = @(Resolve-AdDnsRecord -Name $name -Type $type -DnsServer $via)
                $values = @($answers | ForEach-Object { "$(Get-AdValue $_ 'NameTarget')$(Get-AdValue $_ 'IPAddress')$(Get-AdValue $_ 'NameHost')".TrimEnd('.').ToLowerInvariant() })
                if ($values -notcontains $expected) { $missing += "$type $name -> $expected" }
            }
            catch { $missing += "$type $name (lookup error)" }
        }
        if ($missing.Count -eq 0) { Write-AdFinding -Area $area -Check 'DC records registered' -Target $fqdn -Status 'OK' -Detail "$($lines.Count) record(s) checked via $via" }
        else { Write-AdFinding -Area $area -Check 'DC records registered' -Target $fqdn -Status 'CRITICAL' -Detail ("{0} of {1} missing via {2}: {3}" -f $missing.Count, $lines.Count, $via, (($missing | Select-Object -First 15) -join '; ')) -Fix 'On the DC: check its DNS client points to AD DNS servers, then run nltest /dsregdns (or restart Netlogon).' }
        continue
    }

    try {
        $a = @(Resolve-AdDnsRecord -Name $fqdn -Type A -DnsServer $DnsServer | Where-Object { Get-AdValue $_ 'IPAddress' })
        if ($a.Count -eq 0) {
            Write-AdFinding -Area $area -Check 'Host (A) record' -Target $fqdn -Status 'CRITICAL' -Detail 'Not found.' -Fix 'On the computer: ipconfig /registerdns; check the zone allows secure dynamic updates.'
            continue
        }
        $ips = @($a | ForEach-Object { "$(Get-AdValue $_ 'IPAddress')" } | Sort-Object -Unique)
        Write-AdFinding -Area $area -Check 'Host (A) record' -Target $fqdn -Status $(if ($ips.Count -gt 1) { 'WARN' } else { 'OK' }) -Detail ($ips -join ', ') -Fix $(if ($ips.Count -gt 1) { 'Several addresses: remove stale ones (DNS scavenging) unless the host really has several NICs registered.' } else { '' })
        foreach ($ip in $ips) {
            $octets = $ip.Split('.')
            if ($octets.Count -ne 4) { continue }
            $reverse = "$($octets[3]).$($octets[2]).$($octets[1]).$($octets[0]).in-addr.arpa"
            $ptr = @(Resolve-AdDnsRecord -Name $reverse -Type PTR -DnsServer $DnsServer | ForEach-Object { "$(Get-AdValue $_ 'NameHost')".TrimEnd('.').ToLowerInvariant() })
            $status = if ($ptr -contains $fqdn) { 'OK' } else { 'WARN' }
            Write-AdFinding -Area $area -Check 'Reverse (PTR) record' -Target "$fqdn $ip" -Status $status -Detail $(if ($ptr) { $ptr -join ', ' } else { 'none' }) -Fix $(if ($status -eq 'WARN') { 'Create or correct the PTR record (or enable PTR registration in DHCP/DNS).' } else { '' })
        }
    }
    catch { Write-AdFinding -Area $area -Check 'Host (A) record' -Target $fqdn -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'DNS registration' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
