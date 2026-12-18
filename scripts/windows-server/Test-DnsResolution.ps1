<#
.SYNOPSIS
    Tests name resolution from a server against every DNS server its network adapters use, and shows the DNS client settings.

.DESCRIPTION
    Read-only. "It works from my machine" DNS problems usually come from one bad DNS server in the adapter list,
    a stale record or a wrong suffix. For each server the script:
      - lists the DNS servers and suffix search list on each connected adapter
      - resolves each name in -Name against each DNS server separately (Resolve-DnsName -Server -DnsOnly),
        timing every query
      - optionally compares the answer with -ExpectedAddress
    Verdicts:
      CRITICAL  a name fails on every DNS server, or no DNS server is configured
      WARN      a name fails or answers differently on one DNS server, a query takes over -SlowMs, or the
                answer is not the expected address; a public DNS server is configured on a domain member
      OK        anything else

.PARAMETER ComputerName
    Servers to test from. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER Name
    Names to resolve. Default: the server's own domain (for domain members) and www.microsoft.com.

.PARAMETER ExpectedAddress
    Optional address every answer for the first name must contain.

.PARAMETER SlowMs
    Query time in milliseconds that gives WARN. Default 500.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-DnsResolution.ps1 -Name intranet.contoso.com, _ldap._tcp.dc._msdcs.contoso.com

.EXAMPLE
    .\Test-DnsResolution.ps1 -ComputerName APP01, APP02 -Name sql01.contoso.com -ExpectedAddress 10.0.0.15

.NOTES
    Rights: any user. Uses Get-DnsClientServerAddress, Get-DnsClientGlobalSetting and Resolve-DnsName
    (DnsClient module, Windows Server 2012 and later). SRV names are queried as type SRV, other names as A/AAAA.
    Resolve-DnsName -DnsOnly skips the hosts file and NetBIOS, so a name that only works through the hosts file
    will show as failing here: that is intended.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string[]]$Name,
    [string]$ExpectedAddress,
    [ValidateRange(10, 30000)]
    [int]$SlowMs = 500,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([string[]]$Names)
    $domain = (Get-CimInstance -ClassName Win32_ComputerSystem)
    $isMember = [bool]$domain.PartOfDomain
    if (-not $Names) { $Names = @(if ($isMember) { $domain.Domain }) + 'www.microsoft.com' }
    $adapters = @(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } |
            ForEach-Object { [pscustomobject]@{ Adapter = $_.InterfaceAlias; Servers = @($_.ServerAddresses) } })
    $suffixes = @((Get-DnsClientGlobalSetting).SuffixSearchList)
    $servers = @($adapters | ForEach-Object { $_.Servers } | Select-Object -Unique)
    $tests = foreach ($n in $Names) {
        $type = if ($n.StartsWith('_')) { 'SRV' } else { 'A_AAAA' }
        foreach ($s in $servers) {
            $sw = [Diagnostics.Stopwatch]::StartNew()
            try {
                $answer = @(Resolve-DnsName -Name $n -Server $s -Type $type -DnsOnly -QuickTimeout -ErrorAction Stop)
                $sw.Stop()
                $addresses = @($answer | ForEach-Object {
                        if ($_.PSObject.Properties['IPAddress'] -and $_.IPAddress) { $_.IPAddress }
                        elseif ($_.PSObject.Properties['NameTarget'] -and $_.NameTarget) { $_.NameTarget }
                    } | Sort-Object -Unique)
                [pscustomobject]@{ Name = $n; Server = $s; Ok = $true; Ms = $sw.ElapsedMilliseconds; Answer = ($addresses -join ','); ErrorText = '' }
            } catch {
                $sw.Stop()
                [pscustomobject]@{ Name = $n; Server = $s; Ok = $false; Ms = $sw.ElapsedMilliseconds; Answer = ''; ErrorText = $_.Exception.Message }
            }
        }
    }
    [pscustomobject]@{ IsMember = $isMember; Adapters = $adapters; Suffixes = $suffixes; Tests = @($tests) }
}

$publicDns = '^(8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9|149\.112\.112\.112|208\.67\.22[02]\.22[02])$'

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $d = if ($isLocal) { & $probe $Name } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList (, $Name) -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Check = 'Reachable'; Name = ''; DnsServer = ''; Ms = $null; Answer = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check WinRM (Test-WSMan).' }
        continue
    }
    $adapters = @($d.Adapters)
    if ($adapters.Count -eq 0) {
        [pscustomobject]@{ Computer = $computer; Check = 'DNS servers'; Name = ''; DnsServer = 'none'; Ms = $null; Answer = ''; Status = 'CRITICAL'; Fix = 'No DNS server configured on any adapter.' }
    }
    foreach ($a in $adapters) {
        $public = @($a.Servers | Where-Object { $_ -match $publicDns })
        $status = if ($d.IsMember -and $public.Count) { 'WARN' } else { 'OK' }
        [pscustomobject]@{ Computer = $computer; Check = "DNS servers on $($a.Adapter)"; Name = ''; DnsServer = ($a.Servers -join ', '); Ms = $null; Answer = "Suffix search list: $(@($d.Suffixes) -join ', ')"; Status = $status
            Fix = if ($status -eq 'WARN') { 'Domain members should use only internal DNS servers (public resolvers cannot find domain controllers).' } else { '' } }
    }
    $tests = @($d.Tests)
    $firstName = if ($Name) { $Name[0] } elseif ($tests.Count) { $tests[0].Name } else { '' }
    foreach ($group in ($tests | Group-Object Name)) {
        $okCount = @($group.Group | Where-Object Ok).Count
        $answers = @($group.Group | Where-Object Ok | ForEach-Object { $_.Answer } | Select-Object -Unique)
        foreach ($t in $group.Group) {
            $status = 'OK'; $fix = ''
            if (-not $t.Ok) {
                $status = if ($okCount -eq 0) { 'CRITICAL' } else { 'WARN' }
                $fix = if ($okCount -eq 0) { 'Fails on every DNS server: check the record exists and the zone is reachable.' } else { "Only this DNS server fails ($($t.ErrorText)): fix or remove it from the adapter." }
            } elseif ($answers.Count -gt 1) {
                $status = 'WARN'; $fix = 'DNS servers give different answers: check zone replication or conditional forwarders.'
            } elseif ($ExpectedAddress -and $group.Name -eq $firstName -and ($t.Answer -split ',') -notcontains $ExpectedAddress) {
                $status = 'WARN'; $fix = "Answer does not include $ExpectedAddress. Check for a stale record."
            } elseif ($t.Ms -gt $SlowMs) {
                $status = 'WARN'; $fix = 'Slow answer: check the DNS server load and its forwarders.'
            }
            [pscustomobject]@{ Computer = $computer; Check = 'Resolve'; Name = $t.Name; DnsServer = $t.Server; Ms = $t.Ms; Answer = if ($t.Ok) { $t.Answer } else { $t.ErrorText }; Status = $status; Fix = $fix }
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'DNS resolution test' -PreContent "<h1>DNS resolution test</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
