<#
.SYNOPSIS
    Lists every listening TCP port and UDP endpoint with the process and service behind it, and flags risky ones.

.DESCRIPTION
    Read-only. Answers "what is listening on this server, and who owns it?". For each TCP listener and UDP
    endpoint the script shows the local address, port, process name, process path and the services hosted
    in that process.
      CRITICAL  clear-text remote access listening on all addresses: Telnet 23, FTP 21, VNC 5900
      WARN      SMB 445, RDP 3389, WinRM 5985, SQL Server 1433, NetBIOS 139, LLMNR 5355, or a port in -WatchPort,
                listening on all addresses (check the firewall limits who can reach it)
      OK        anything else (loopback listeners are always OK)

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER WatchPort
    Extra ports to flag as WARN when they listen on all addresses.

.PARAMETER TcpOnly
    Skip UDP endpoints.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-ListeningPorts.ps1 -TcpOnly | Sort-Object Port | Format-Table Protocol, Address, Port, Process, Services, Status

.EXAMPLE
    .\Get-ListeningPorts.ps1 -ComputerName WEB01, WEB02 -WatchPort 8080, 8443 -CsvPath .\ports.csv

.NOTES
    Rights: local administrator (needed to see process names for services running as SYSTEM).
    Uses Get-NetTCPConnection -State Listen, Get-NetUDPEndpoint (NetTCPIP module), Get-Process and Win32_Service.
    A listener is not the same as reachable: combine with Get-FirewallRuleReview.ps1.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 65535)]
    [int[]]$WatchPort,
    [switch]$TcpOnly,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([bool]$TcpOnly)
    $procs = @{}
    Get-Process | ForEach-Object { $procs[[int]$_.Id] = $_ }
    $svcByPid = @{}
    Get-CimInstance -ClassName Win32_Service -Filter 'ProcessId<>0' | ForEach-Object {
        $key = [int]$_.ProcessId
        if (-not $svcByPid.ContainsKey($key)) { $svcByPid[$key] = @() }
        $svcByPid[$key] += $_.Name
    }
    $endpoints = @(Get-NetTCPConnection -State Listen | ForEach-Object { [pscustomobject]@{ Protocol = 'TCP'; Address = $_.LocalAddress; Port = [int]$_.LocalPort; ProcessId = [int]$_.OwningProcess } })
    if (-not $TcpOnly) {
        $endpoints += @(Get-NetUDPEndpoint | ForEach-Object { [pscustomobject]@{ Protocol = 'UDP'; Address = $_.LocalAddress; Port = [int]$_.LocalPort; ProcessId = [int]$_.OwningProcess } })
    }
    foreach ($e in $endpoints) {
        $p = $procs[$e.ProcessId]
        $path = ''
        if ($p) { try { $path = [string]$p.Path } catch { $path = '' } }
        [pscustomobject]@{
            Protocol  = $e.Protocol
            Address   = $e.Address
            Port      = $e.Port
            ProcessId = $e.ProcessId
            Process   = if ($p) { $p.ProcessName } else { '' }
            Path      = $path
            Services  = if ($svcByPid.ContainsKey($e.ProcessId)) { ($svcByPid[$e.ProcessId] -join ',') } else { '' }
        }
    }
}

$critical = @{ 21 = 'FTP (clear text)'; 23 = 'Telnet (clear text)'; 5900 = 'VNC' }
$warn = @{ 445 = 'SMB'; 3389 = 'RDP'; 5985 = 'WinRM HTTP'; 1433 = 'SQL Server'; 139 = 'NetBIOS session'; 5355 = 'LLMNR' }
foreach ($p in @($WatchPort)) { if ($p -and -not $warn.ContainsKey($p)) { $warn[$p] = 'on your watch list' } }

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $rows = @(if ($isLocal) { & $probe ([bool]$TcpOnly) } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList ([bool]$TcpOnly) -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Protocol = ''; Address = ''; Port = $null; Process = 'Reachable'; Path = ''; Services = ''; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    $rows | Sort-Object Protocol, Port, Address -Unique | ForEach-Object {
        $allAddresses = $_.Address -in @('0.0.0.0', '::')
        $status = 'OK'; $fix = ''
        if ($allAddresses -and $_.Protocol -eq 'TCP' -and $critical.ContainsKey($_.Port)) {
            $status = 'CRITICAL'; $fix = "$($critical[$_.Port]) is listening on all addresses. Remove it or replace it with an encrypted alternative."
        } elseif ($allAddresses -and $warn.ContainsKey($_.Port)) {
            $status = 'WARN'; $fix = "$($warn[$_.Port]) is listening on all addresses. Make sure the firewall only allows admin or client subnets."
        }
        [pscustomobject]@{ Computer = $computer; Protocol = $_.Protocol; Address = $_.Address; Port = $_.Port; Process = $_.Process; Path = $_.Path; Services = $_.Services; Status = $status; Fix = $fix }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Listening ports' -PreContent "<h1>Listening ports</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
