<#
.SYNOPSIS
    Tests the network path from a server to one or more targets: DNS, ping, TCP ports, the route used and the largest packet that passes (path MTU).

.DESCRIPTION
    Read-only. Run it from the server that has the problem (use -ComputerName to run it there remotely).
    For each target it reports:
      - Resolve   the address the name resolves to
      - Route     the local interface, source address and next hop Windows picks (Find-NetRoute)
      - Ping      round-trip time (ICMP may be blocked; a failed ping alone is not a fault)
      - Port n    TCP connect result and time for each -Port
      - Path MTU  largest unfragmented packet, found with Don't Fragment pings. Below 1500 usually means a VPN,
                  tunnel or misconfigured link; very small values break SMB, RDP and TLS handshakes in odd ways.
    Verdicts: CRITICAL if the name does not resolve or a TCP port fails; WARN if ping fails, a port is slow
    (over -SlowMs) or path MTU is below 1500; OK otherwise.

.PARAMETER Target
    Host names or IP addresses to test.

.PARAMETER Port
    TCP ports to test on every target, for example 443, 445, 3389. Default 443.

.PARAMETER ComputerName
    Server to run the tests from. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER SkipMtu
    Skip the path MTU test (it sends up to about 12 pings).

.PARAMETER SlowMs
    TCP connect time in milliseconds that gives WARN. Default 300.

.PARAMETER TimeoutMs
    Timeout for each TCP connect and ping. Default 3000.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-NetworkPath.ps1 -Target sql01.contoso.com -Port 1433, 445

.EXAMPLE
    .\Test-NetworkPath.ps1 -ComputerName APP01 -Target login.microsoftonline.com, fs01 -Port 443, 445 -HtmlReport .\path.html

    Runs the tests on APP01 (not on your workstation) and saves a report.

.NOTES
    Rights: any user. Uses Resolve-DnsName, Find-NetRoute (NetTCPIP module), System.Net.Sockets.TcpClient and
    System.Net.NetworkInformation.Ping with DontFragment. Path MTU is reported as payload + 28 bytes (IPv4 + ICMP
    headers) and is IPv4 only. Firewalls that drop ICMP make the MTU test UNKNOWN.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string[]]$Target,
    [ValidateRange(1, 65535)]
    [int[]]$Port = @(443),
    [ValidateNotNullOrEmpty()]
    [string]$ComputerName = 'localhost',
    [switch]$SkipMtu,
    [ValidateRange(1, 60000)]
    [int]$SlowMs = 300,
    [ValidateRange(100, 60000)]
    [int]$TimeoutMs = 3000,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([string[]]$Targets, [int[]]$Ports, [bool]$SkipMtu, [int]$TimeoutMs)
    foreach ($t in $Targets) {
        $ip = $null
        try {
            $parsed = $null
            if ([Net.IPAddress]::TryParse($t, [ref]$parsed)) { $ip = $parsed.ToString() }
            else { $ip = @(Resolve-DnsName -Name $t -Type A -ErrorAction Stop | Where-Object { $_.PSObject.Properties['IPAddress'] -and $_.IPAddress })[0].IPAddress }
            [pscustomobject]@{ Target = $t; Test = 'Resolve'; Ok = $true; Ms = $null; Detail = $ip }
        } catch {
            [pscustomobject]@{ Target = $t; Test = 'Resolve'; Ok = $false; Ms = $null; Detail = $_.Exception.Message }
            continue
        }
        try {
            $route = @(Find-NetRoute -RemoteIPAddress $ip -ErrorAction Stop)
            $src = ($route | Where-Object { $_.PSObject.Properties['IPAddress'] -and $_.IPAddress } | Select-Object -First 1)
            $hop = ($route | Where-Object { $_.PSObject.Properties['NextHop'] } | Select-Object -First 1)
            [pscustomobject]@{ Target = $t; Test = 'Route'; Ok = $true; Ms = $null; Detail = "interface $($src.InterfaceAlias), source $($src.IPAddress), next hop $($hop.NextHop)" }
        } catch {
            [pscustomobject]@{ Target = $t; Test = 'Route'; Ok = $false; Ms = $null; Detail = $_.Exception.Message }
        }
        $pinger = New-Object System.Net.NetworkInformation.Ping
        try {
            $reply = $pinger.Send($ip, $TimeoutMs)
            [pscustomobject]@{ Target = $t; Test = 'Ping'; Ok = ($reply.Status -eq 'Success'); Ms = $reply.RoundtripTime; Detail = [string]$reply.Status }
        } catch {
            [pscustomobject]@{ Target = $t; Test = 'Ping'; Ok = $false; Ms = $null; Detail = $_.Exception.Message }
        }
        foreach ($p in $Ports) {
            $client = New-Object System.Net.Sockets.TcpClient
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                $task = $client.ConnectAsync($ip, $p)
                $done = $task.Wait($TimeoutMs)
                $sw.Stop()
                $ok = $done -and $client.Connected
                [pscustomobject]@{ Target = $t; Test = "Port $p"; Ok = $ok; Ms = $sw.ElapsedMilliseconds; Detail = if ($ok) { 'connected' } elseif ($done) { 'refused or reset' } else { "no answer in $TimeoutMs ms (filtered?)" } }
            } catch {
                $sw.Stop()
                $msg = if ($_.Exception.InnerException) { $_.Exception.InnerException.Message } else { $_.Exception.Message }
                [pscustomobject]@{ Target = $t; Test = "Port $p"; Ok = $false; Ms = $sw.ElapsedMilliseconds; Detail = $msg }
            } finally { $client.Dispose() }
        }
        if (-not $SkipMtu) {
            $options = New-Object System.Net.NetworkInformation.PingOptions(64, $true)
            $low = 548; $high = 1472; $best = $null; $blocked = $false
            $first = $pinger.Send($ip, $TimeoutMs, (New-Object byte[] $low), $options)
            if ($first.Status -ne 'Success') { $blocked = $true }
            else {
                $best = $low
                while ($low -le $high) {
                    $mid = [int][math]::Floor(($low + $high) / 2)
                    $r = $pinger.Send($ip, $TimeoutMs, (New-Object byte[] $mid), $options)
                    if ($r.Status -eq 'Success') { $best = $mid; $low = $mid + 1 } else { $high = $mid - 1 }
                }
            }
            [pscustomobject]@{ Target = $t; Test = 'Path MTU'; Ok = -not $blocked; Ms = $null; Detail = if ($blocked) { 'ICMP blocked or host down' } else { [string]($best + 28) } }
        }
        $pinger.Dispose()
    }
}

$arguments = @($Target, $Port, [bool]$SkipMtu, $TimeoutMs)
$isLocal = $ComputerName -in @('localhost', '.', $env:COMPUTERNAME)
$results = @()
try {
    $rows = @(if ($isLocal) { & $probe @arguments } else { Invoke-Command -ComputerName $ComputerName -ScriptBlock $probe -ArgumentList $arguments -ErrorAction Stop })
} catch {
    $rows = @()
    $results = @([pscustomobject]@{ Source = $ComputerName; Target = ''; Test = 'Reachable'; Ms = $null; Detail = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check WinRM (Test-WSMan).' })
}

if ($rows.Count) {
    $results = @(foreach ($r in $rows) {
            $status = 'OK'; $fix = ''
            switch -Wildcard ($r.Test) {
                'Resolve' { if (-not $r.Ok) { $status = 'CRITICAL'; $fix = 'Name does not resolve from this server. Run Test-DnsResolution.ps1.' } }
                'Route' { if (-not $r.Ok) { $status = 'WARN'; $fix = 'No route found: check the default gateway and static routes (Get-NetRoute).' } }
                'Ping' { if (-not $r.Ok) { $status = 'WARN'; $fix = 'No ping reply. Often just ICMP blocked; judge by the port tests.' } }
                'Port *' {
                    if (-not $r.Ok) { $status = 'CRITICAL'; $fix = 'TCP connect failed: "refused" means nothing listens or a host firewall rejects; "no answer" usually means a network firewall drops it.' }
                    elseif ($r.Ms -gt $SlowMs) { $status = 'WARN'; $fix = 'Slow TCP connect: check latency, proxies and inspection devices on the path.' }
                }
                'Path MTU' {
                    if (-not $r.Ok) { $status = 'UNKNOWN'; $fix = 'Cannot test MTU without ICMP.' }
                    elseif ([int]$r.Detail -lt 1500) { $status = 'WARN'; $fix = 'Path MTU below 1500: expected over VPN/tunnels; otherwise check for an MTU mismatch. Large SMB/TLS packets may stall if ICMP "fragmentation needed" is blocked.' }
                }
            }
            [pscustomobject]@{ Source = $ComputerName; Target = $r.Target; Test = $r.Test; Ms = $r.Ms; Detail = $r.Detail; Status = $status; Fix = $fix }
        })
}

if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Network path test' -PreContent "<h1>Network path test from $ComputerName</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
