<#
.SYNOPSIS
    Finds network security group rules that allow inbound traffic from the Internet, especially to
    RDP, SSH, WinRM, SMB and database ports.

.DESCRIPTION
    Read-only. Reads every NSG in the current subscription with Get-AzNetworkSecurityGroup and checks
    its custom inbound Allow rules. A source counts as "the Internet" when it is *, Any, Internet,
    0.0.0.0/0 or ::/0.

    Verdicts:
      WARN      open to the Internet on a port that is not in -SensitivePort (for example 443)
      CRITICAL  open to the Internet on a sensitive port, or on all ports
    Rules that are not open to the Internet are not listed.

.PARAMETER SensitivePort
    Ports that must never be open to the Internet. Default: 22 (SSH), 23 (Telnet), 135, 139, 445 (SMB),
    1433 (SQL), 3306 (MySQL), 3389 (RDP), 5432 (PostgreSQL), 5985 and 5986 (WinRM), 27017 (MongoDB).

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzNsgOpenToInternet.ps1 | Format-Table Nsg, Rule, Ports, Source, AttachedTo, Status

.NOTES
    Minimum role: Reader on the subscription.
    Modules: Az.Accounts, Az.Network. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: SecurityRules properties (Name, Direction, Access, Priority, Protocol,
    SourceAddressPrefix, DestinationPortRange) and the NetworkInterfaces/Subnets lists checked against
    the installed module (both prefixes and ranges are lists). The rule is reported even when a
    higher-priority deny rule in the same NSG would block it; check with Test-AzVmConnectivity.ps1.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 65535)]
    [int[]]$SensitivePort = @(22, 23, 135, 139, 445, 1433, 3306, 3389, 5432, 5985, 5986, 27017),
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

function Get-SensitiveHit {
    # Returns the sensitive ports covered by the rule's port ranges; 'all' for * or 0-65535.
    param([string[]]$Range, [int[]]$Ports)
    $hits = foreach ($r in $Range) {
        if ($r -eq '*' -or $r -eq '0-65535') { 'all'; continue }
        if ($r -match '^(\d+)-(\d+)$') { $Ports | Where-Object { $_ -ge [int]$Matches[1] -and $_ -le [int]$Matches[2] } }
        elseif ($r -match '^\d+$') { $Ports | Where-Object { $_ -eq [int]$r } }
    }
    @($hits | Sort-Object -Unique)
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$internet = '*', 'Any', 'Internet', '0.0.0.0/0', '0.0.0.0', '::/0'
$rows = foreach ($nsg in @(Get-AzNetworkSecurityGroup)) {
    $attached = @(
        @($nsg.NetworkInterfaces | Where-Object { $_ } | ForEach-Object { 'nic:' + ($_.Id -split '/')[-1] })
        @($nsg.Subnets | Where-Object { $_ } | ForEach-Object { $parts = $_.Id -split '/'; "subnet:$($parts[-3])/$($parts[-1])" })
    )
    foreach ($rule in @($nsg.SecurityRules)) {
        if ($rule.Direction -ne 'Inbound' -or $rule.Access -ne 'Allow') { continue }
        $sources = @($rule.SourceAddressPrefix | Where-Object { $_ })
        $openSources = @($sources | Where-Object { $internet -contains $_ })
        if ($openSources.Count -eq 0) { continue }
        $ports = @($rule.DestinationPortRange | Where-Object { $_ })
        $hits = @(Get-SensitiveHit -Range $ports -Ports $SensitivePort)
        $status = if ($hits.Count -gt 0) { 'CRITICAL' } else { 'WARN' }
        [pscustomobject]@{
            ResourceGroup = $nsg.ResourceGroupName
            Nsg           = $nsg.Name
            Rule          = $rule.Name
            Priority      = $rule.Priority
            Protocol      = $rule.Protocol
            Ports         = $ports -join ', '
            Source        = $openSources -join ', '
            SensitivePort = $hits -join ', '
            AttachedTo    = if ($attached) { $attached -join ', ' } else { 'not attached' }
            Status        = $status
            Fix           = if ($status -eq 'CRITICAL') { 'Remove the rule or limit the source to named IP ranges; for RDP and SSH use Azure Bastion or just-in-time VM access.' } else { 'Confirm this service is meant to be public; put a WAF or Front Door in front of web workloads.' }
            NsgId         = $nsg.Id
        }
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure NSG rules open to the Internet: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
