<#
.SYNOPSIS
    Reviews Windows Firewall profiles and enabled inbound allow rules, and flags rules that are open to everyone.

.DESCRIPTION
    Read-only. For each server:
      - Each profile (Domain, Private, Public): CRITICAL if the firewall is off, WARN if default inbound is Allow
      - Each enabled inbound Allow rule (non-default rules only unless -IncludeBuiltIn):
          CRITICAL  any port from any address (RemoteAddress Any and LocalPort Any)
          WARN      a remote-admin or file-sharing port (RDP 3389, SMB 445, WinRM 5985/5986, SQL 1433,
                    RPC 135, Telnet 23, FTP 21, VNC 5900) open from any address
          OK        everything else
    Rules come from all policy stores the server applies (ActiveStore), so Group Policy rules are included.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER IncludeBuiltIn
    Also review rules that came with Windows (they have a rule group). Noisier.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-FirewallRuleReview.ps1 | Where-Object Status -ne 'OK' | Format-Table Rule, Ports, RemoteAddress, Status -AutoSize

.EXAMPLE
    .\Get-FirewallRuleReview.ps1 -ComputerName WEB01 -IncludeBuiltIn -CsvPath .\fw.csv

.NOTES
    Rights: local administrator. Uses Get-NetFirewallProfile, Get-NetFirewallRule, Get-NetFirewallPortFilter and
    Get-NetFirewallAddressFilter (NetSecurity module, Windows Server 2012 and later).
    Reading the filters for thousands of rules can take a minute or two.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [switch]$IncludeBuiltIn,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([bool]$IncludeBuiltIn)
    $profiles = @(Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object {
            [pscustomobject]@{ Name = [string]$_.Name; Enabled = [string]$_.Enabled; DefaultInbound = [string]$_.DefaultInboundAction }
        })
    $rules = @(Get-NetFirewallRule -PolicyStore ActiveStore -Direction Inbound -Action Allow -Enabled True |
            Where-Object { $IncludeBuiltIn -or -not $_.Group } | ForEach-Object {
                $port = $_ | Get-NetFirewallPortFilter
                $addr = $_ | Get-NetFirewallAddressFilter
                [pscustomobject]@{
                    Name          = $_.DisplayName
                    Profile       = [string]$_.Profile
                    Protocol      = [string]$port.Protocol
                    LocalPort     = (@($port.LocalPort) -join ',')
                    RemoteAddress = (@($addr.RemoteAddress) -join ',')
                    Program       = [string]($_ | Get-NetFirewallApplicationFilter).Program
                    Source        = [string]$_.PolicyStoreSourceType
                }
            })
    [pscustomobject]@{ Profiles = $profiles; Rules = $rules }
}

$sensitive = @{ '3389' = 'RDP'; '445' = 'SMB'; '5985' = 'WinRM'; '5986' = 'WinRM HTTPS'; '1433' = 'SQL Server'; '135' = 'RPC'; '23' = 'Telnet'; '21' = 'FTP'; '5900' = 'VNC' }

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $data = if ($isLocal) { & $probe ([bool]$IncludeBuiltIn) } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList ([bool]$IncludeBuiltIn) -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Type = 'Reachable'; Rule = ''; Profile = ''; Protocol = ''; Ports = ''; RemoteAddress = ''; Program = ''; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    foreach ($p in @($data.Profiles)) {
        $status = if ($p.Enabled -ne 'True') { 'CRITICAL' } elseif ($p.DefaultInbound -eq 'Allow') { 'WARN' } else { 'OK' }
        [pscustomobject]@{ Computer = $computer; Type = 'Profile'; Rule = $p.Name; Profile = $p.Name; Protocol = ''; Ports = ''; RemoteAddress = ''; Program = "Enabled=$($p.Enabled); DefaultInbound=$($p.DefaultInbound)"; Status = $status
            Fix = switch ($status) { 'CRITICAL' { "Turn the $($p.Name) profile on (Group Policy or Set-NetFirewallProfile) after checking the rules you need exist." } 'WARN' { 'Set default inbound action to Block.' } default { '' } } }
    }
    foreach ($r in @($data.Rules)) {
        $anyAddress = $r.RemoteAddress -in @('Any', '*', '')
        $ports = @($r.LocalPort -split ',')
        $status = 'OK'; $fix = ''
        if ($anyAddress -and ($r.LocalPort -in @('Any', '*', '')) -and ($r.Program -in @('', 'Any'))) {
            $status = 'CRITICAL'; $fix = 'Allows every port from any address. Limit it to the ports and source subnets that need it.'
        } elseif ($anyAddress) {
            $hits = @($ports | Where-Object { $sensitive.ContainsKey($_) } | ForEach-Object { "$_ ($($sensitive[$_]))" })
            if ($hits.Count) { $status = 'WARN'; $fix = "Admin or file-sharing port open from any address: $($hits -join ', '). Restrict RemoteAddress to admin subnets or a jump host." }
        }
        [pscustomobject]@{ Computer = $computer; Type = 'Inbound allow'; Rule = $r.Name; Profile = $r.Profile; Protocol = $r.Protocol; Ports = $r.LocalPort; RemoteAddress = $r.RemoteAddress; Program = $r.Program; Status = $status; Fix = $fix }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Firewall rule review' -PreContent "<h1>Firewall rule review</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
