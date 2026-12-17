<#
.SYNOPSIS
    Explains why a VM port is or is not reachable: reads the effective NSG rules and effective routes
    on each network interface of the VM and evaluates a port and source against them.

.DESCRIPTION
    Read-only. For each NIC of the VM it reads:
      - effective security rules (NIC and subnet NSGs merged, as Azure applies them), and
      - effective routes (system, BGP and user-defined routes).
    It then finds the first inbound rule, by priority, that matches -Port, -Protocol and -Source, and
    reports the route that outbound traffic to -Destination would use.

    Verdicts:
      OK        inbound traffic is allowed and the route has a usable next hop
      WARN      allowed, but the port is a management port open to any source or the Internet
      CRITICAL  denied by an NSG rule, or the route's next hop is None (traffic is dropped)
      UNKNOWN   effective rules or routes could not be read (for example the VM is not running)

    This script does not test the guest OS firewall or whether a service is listening. Use
    Network Watcher connection troubleshoot for an end-to-end test.

.PARAMETER ResourceGroupName
    Resource group of the VM.

.PARAMETER VmName
    Name of the VM.

.PARAMETER Port
    Destination port to test. Default 3389.

.PARAMETER Protocol
    Tcp or Udp. Default Tcp.

.PARAMETER Source
    Source to test: Internet (default), VirtualNetwork, AzureLoadBalancer, or an IPv4 address.
    An IPv4 address is matched against address prefixes; service tags are matched by name.

.PARAMETER Destination
    IPv4 address to look up in the effective routes. Default 0.0.0.0 (the default route).

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Test-AzVmConnectivity.ps1 -ResourceGroupName rg-app -VmName vm-app-01 -Port 443 -Source 203.0.113.10

.EXAMPLE
    .\Test-AzVmConnectivity.ps1 -ResourceGroupName rg-app -VmName vm-app-01 -Port 22 -Destination 10.20.0.4

.NOTES
    Minimum role: Reader is NOT enough. Reading effective rules and routes calls the actions
    Microsoft.Network/networkInterfaces/effectiveNetworkSecurityGroups/action and
    .../effectiveRouteTable/action. Use Network Contributor, or a custom read-only role with those two
    actions plus */read. The VM must be running.
    Modules: Az.Accounts, Az.Compute, Az.Network. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: Get-AzEffectiveNetworkSecurityGroup and Get-AzEffectiveRouteTable parameters and the
    rule properties (Name, Direction, Access, Priority, Protocol, DestinationPortRange,
    SourceAddressPrefix, ExpandedSourceAddressPrefix) and route properties (AddressPrefix,
    NextHopType, NextHopIpAddress, State, Source) checked against the installed module. Application
    security groups in rules are not evaluated.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$ResourceGroupName,
    [Parameter(Mandatory)]
    [string]$VmName,
    [ValidateRange(1, 65535)]
    [int]$Port = 3389,
    [ValidateSet('Tcp', 'Udp')]
    [string]$Protocol = 'Tcp',
    [ValidateNotNullOrEmpty()]
    [string]$Source = 'Internet',
    [ValidateScript({ [System.Net.IPAddress]::TryParse($_, [ref]$null) })]
    [string]$Destination = '0.0.0.0',
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Export-Report {
    # Optional CSV and HTML copies of the result. Values are HTML-encoded by ConvertTo-Html.
    param([object[]]$Rows, [string]$Title, [string]$Csv, [string]$Html)
    if ($Csv) { $Rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding utf8 }
    if ($Html) {
        $head = '<title>{0}</title><style>body{{font-family:Segoe UI,Arial,sans-serif;font-size:13px}}table{{border-collapse:collapse}}th,td{{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}}th{{background:#f3f3f3}}</style>' -f [System.Net.WebUtility]::HtmlEncode($Title)
        $intro = '<h1>{0}</h1><p>Read-only report generated {1} UTC.</p>' -f [System.Net.WebUtility]::HtmlEncode($Title), (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')
        $document = ($Rows | ConvertTo-Html -Head $head -PreContent $intro | Out-String) -replace '<td>CRITICAL</td>', '<td style="background:#f8d7da">CRITICAL</td>' -replace '<td>WARN</td>', '<td style="background:#fff3cd">WARN</td>' -replace '<td>UNKNOWN</td>', '<td style="background:#e2e3e5">UNKNOWN</td>'
        $document | Out-File -LiteralPath $Html -Encoding utf8
    }
}

function Test-PortRange {
    param([string[]]$Range, [int]$Value)
    foreach ($r in $Range) {
        if ($r -eq '*' -or $r -eq '0-65535') { return $true }
        if ($r -match '^(\d+)-(\d+)$') { if ($Value -ge [int]$Matches[1] -and $Value -le [int]$Matches[2]) { return $true } }
        elseif ($r -match '^\d+$' -and [int]$r -eq $Value) { return $true }
    }
    return $false
}

function Test-InPrefix {
    # True when the IPv4 address is inside the CIDR prefix.
    param([string]$Address, [string]$Prefix)
    if ($Prefix -notmatch '^(\d+\.\d+\.\d+\.\d+)(/(\d+))?$') { return $false }
    $bits = if ($Matches[3]) { [int]$Matches[3] } else { 32 }
    $toNumber = { param($ip) $b = ([System.Net.IPAddress]::Parse($ip)).GetAddressBytes(); [uint32](([uint32]$b[0] -shl 24) -bor ([uint32]$b[1] -shl 16) -bor ([uint32]$b[2] -shl 8) -bor [uint32]$b[3]) }
    if ($bits -eq 0) { return $true }
    $mask = [uint32]([uint32]::MaxValue -shl (32 - $bits))
    return ((& $toNumber $Address) -band $mask) -eq ((& $toNumber $Matches[1]) -band $mask)
}

function Test-SourceMatch {
    param($Rule, [string]$Candidate)
    $prefixes = @($Rule.SourceAddressPrefix) + @(if ($Rule.PSObject.Properties['ExpandedSourceAddressPrefix']) { $Rule.ExpandedSourceAddressPrefix }) | Where-Object { $_ }
    $isAddress = [System.Net.IPAddress]::TryParse($Candidate, [ref]$null)
    foreach ($p in $prefixes) {
        if ($p -in '*', '0.0.0.0/0') { return $true }
        if ($p -eq $Candidate) { return $true }
        if ($isAddress -and (Test-InPrefix -Address $Candidate -Prefix $p)) { return $true }
        if (-not $isAddress -and $p -match "^(Tag/)?$([regex]::Escape($Candidate))$") { return $true }
    }
    return $false
}

function Join-Row {
    # Ordered row: base columns first, values from Extra win.
    param([System.Collections.Specialized.OrderedDictionary]$Base, [hashtable]$Extra)
    $row = [ordered]@{}
    foreach ($k in $Base.Keys) { $row[$k] = $Base[$k] }
    foreach ($k in 'Rule', 'RuleAccess', 'RulePriority', 'Route', 'NextHop', 'Status', 'Fix') { if ($Extra.ContainsKey($k)) { $row[$k] = $Extra[$k] } elseif (-not $row.Contains($k)) { $row[$k] = '' } }
    [pscustomobject]$row
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$managementPorts = 22, 3389, 5985, 5986
$vm = Get-AzVM -ResourceGroupName $ResourceGroupName -Name $VmName
$rows = foreach ($nicRef in @($vm.NetworkProfile.NetworkInterfaces)) {
    $nicName = ($nicRef.Id -split '/')[-1]
    $nicGroup = ($nicRef.Id -split '/')[4]
    $base = [ordered]@{ Vm = $VmName; Nic = $nicName; Test = "$Protocol/$Port from $Source"; Rule = ''; RuleAccess = ''; RulePriority = $null; Route = ''; NextHop = '' }

    try {
        $groups = @(Get-AzEffectiveNetworkSecurityGroup -NetworkInterfaceName $nicName -ResourceGroupName $nicGroup)
        $routes = @(Get-AzEffectiveRouteTable -NetworkInterfaceName $nicName -ResourceGroupName $nicGroup)
    } catch {
        Join-Row -Base $base -Extra @{ Status = 'UNKNOWN'; Fix = "Could not read effective rules or routes: $($_.Exception.Message). The VM must be running and you need Network Contributor or the effective* actions." }
        continue
    }

    # Azure evaluates the subnet NSG and the NIC NSG separately for inbound traffic; both must allow.
    $decision = 'Allow'; $deciding = @()
    foreach ($g in $groups) {
        $match = @($g.EffectiveSecurityRules | Where-Object {
                $_.Direction -eq 'Inbound' -and ($_.Protocol -in 'All', '*', $Protocol) -and (Test-PortRange -Range $_.DestinationPortRange -Value $Port) -and (Test-SourceMatch -Rule $_ -Candidate $Source)
            } | Sort-Object Priority | Select-Object -First 1)
        if ($match) {
            $deciding += $match[0]
            if ($match[0].Access -eq 'Deny') { $decision = 'Deny' }
        }
    }
    if (-not $groups) { $decision = 'Allow (no NSG)' }

    $bestRoute = $null; $bestLength = -1
    foreach ($r in $routes | Where-Object { $_.State -eq 'Active' }) {
        foreach ($prefix in @($r.AddressPrefix)) {
            if ($prefix -match '/(\d+)$' -and [int]$Matches[1] -gt $bestLength -and (Test-InPrefix -Address $Destination -Prefix $prefix)) { $bestRoute = $r; $bestLength = [int]$Matches[1]; $bestPrefix = $prefix }
        }
    }

    $status = 'OK'; $fix = ''
    $openToAll = $decision -like 'Allow*' -and $Source -in 'Internet', '0.0.0.0', '*'
    if ($decision -eq 'Deny') {
        $status = 'CRITICAL'
        $fix = "Denied by $(($deciding | Where-Object Access -eq 'Deny' | Select-Object -First 1).Name). Add an allow rule with a lower priority number for the source you need, scoped as tightly as possible."
    } elseif ($bestRoute -and $bestRoute.NextHopType -eq 'None') {
        $status = 'CRITICAL'
        $fix = "Route $bestPrefix sends traffic to next hop None (dropped). Check the user-defined route table on the subnet."
    } elseif ($openToAll -and $managementPorts -contains $Port) {
        $status = 'WARN'
        $fix = 'A management port is reachable from the Internet. Use Azure Bastion or just-in-time VM access instead.'
    }
    $ruleNames = @($deciding | ForEach-Object { $_.Name }) -join ', '
    Join-Row -Base $base -Extra @{
        Rule         = if ($ruleNames) { $ruleNames } else { 'no matching rule' }
        RuleAccess   = $decision
        RulePriority = (@($deciding | ForEach-Object { $_.Priority }) -join ', ')
        Route        = if ($bestRoute) { "$bestPrefix ($($bestRoute.Source))" } else { 'no route' }
        NextHop      = if ($bestRoute) { (@($bestRoute.NextHopType) + @($bestRoute.NextHopIpAddress) | Where-Object { $_ }) -join ' ' } else { '' }
        Status       = $status
        Fix          = $fix
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure VM connectivity: $VmName" -Csv $CsvPath -Html $HtmlReport
$rows
