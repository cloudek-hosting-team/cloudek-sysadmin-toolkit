<#
.SYNOPSIS
    Tests from this computer the TCP ports clients and other DCs use to reach each domain controller.

.DESCRIPTION
    Read-only. Opens a TCP connection to each port and closes it again:
      53 DNS, 88 Kerberos, 135 RPC endpoint mapper, 389 LDAP, 445 SMB, 464 Kerberos password,
      3268 Global Catalog (GCs only), 9389 AD Web Services, and 636 / 3269 (LDAPS, only reported
      as INFO when closed because LDAPS needs a certificate).
    Replication also uses dynamic RPC ports (49152-65535 by default), which this script does not
    scan; a 1722 replication error with 135 open usually means those are blocked.

.PARAMETER ComputerName
    Domain controllers to test. Default: every DC in the domain.

.PARAMETER TimeoutMilliseconds
    Per-port timeout. Default 2000.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdDcConnectivity.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: Domain Users. Results describe the network path from this computer only.
    Status: parsed, linted and behaviour-tested with a stubbed port test; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(200, 30000)]
    [int]$TimeoutMilliseconds = 2000,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$ports = @{ 53 = 'DNS'; 88 = 'Kerberos'; 135 = 'RPC endpoint mapper'; 389 = 'LDAP'; 445 = 'SMB'; 464 = 'Kerberos password change'; 636 = 'LDAPS'; 3268 = 'Global Catalog'; 3269 = 'Global Catalog over TLS'; 9389 = 'AD Web Services' }
$splat = Get-AdServerSplat -Server $Server
$gcNames = @()
try { $gcNames = @(Get-ADDomainController -Filter { IsGlobalCatalog -eq $true } @splat | ForEach-Object { $_.HostName }) } catch { Write-Verbose 'GC list unknown' }

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    foreach ($port in ($ports.Keys | Sort-Object)) {
        $isGc = $gcNames -contains $dc
        if ($port -in 3268, 3269 -and -not $isGc) { continue }
        $open = Test-AdTcpPort -ComputerName $dc -Port $port -TimeoutMilliseconds $TimeoutMilliseconds
        $status = if ($open) { 'OK' } elseif ($port -in 636, 3269) { 'INFO' } elseif ($port -eq 9389) { 'WARN' } else { 'CRITICAL' }
        $fix = switch ($status) {
            'INFO' { 'LDAPS is not offered (no suitable certificate) or blocked; needed only if applications use LDAPS.' }
            'WARN' { 'AD Web Services is unreachable: the ActiveDirectory PowerShell module and ADAC will not work against this DC.' }
            'CRITICAL' { "Port $port is closed or filtered between here and the DC: check firewalls and that the service is running." }
            default { '' }
        }
        Write-AdFinding -Area 'Health' -Check "TCP $port $($ports[$port])" -Target $dc -Status $status -Detail $(if ($open) { 'open' } else { 'no connection' }) -Fix $fix
    }
}

Export-AdReport -InputObject $results -Title 'Domain controller connectivity' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
