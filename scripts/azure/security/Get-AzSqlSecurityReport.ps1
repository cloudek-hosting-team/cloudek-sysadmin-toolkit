<#
.SYNOPSIS
    Checks every Azure SQL logical server for open firewall rules, auditing, TLS version, public
    network access and a Microsoft Entra administrator.

.DESCRIPTION
    Read-only. Reads servers with Get-AzSqlServer, firewall rules with Get-AzSqlServerFirewallRule,
    server auditing with Get-AzSqlServerAudit and the Entra administrator with
    Get-AzSqlServerActiveDirectoryAdministrator. One row per server, plus one row per risky
    firewall rule.

    Verdicts:
      OK        no findings
      WARN      "Allow Azure services" rule (0.0.0.0) on, public network access on, no Entra
                administrator, or a firewall rule wider than -MaxRuleAddresses addresses
      CRITICAL  a firewall rule that opens the server to the whole Internet, auditing off, or minimum
                TLS below 1.2
      UNKNOWN   a setting could not be read

.PARAMETER MaxRuleAddresses
    A firewall rule covering more addresses than this is WARN. Default 256 (a /24).

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzSqlSecurityReport.ps1 | Where-Object Status -ne 'OK' | Format-Table Server, Item, Finding, Status

.NOTES
    Minimum role: Reader on the subscription (SQL Security Manager is not needed to read).
    Modules: Az.Accounts, Az.Sql. Run Connect-AzAccount and pick the subscription with Set-AzContext
    before running.
    Verified: AzureSqlServerModel (ServerName, ResourceGroupName, MinimalTlsVersion,
    PublicNetworkAccess), firewall rule (FirewallRuleName, StartIpAddress, EndIpAddress) and
    ServerAuditModel (BlobStorageTargetState, LogAnalyticsTargetState, EventHubTargetState) checked
    against the installed module. Database-level auditing and Azure SQL Managed Instance are not
    covered.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 16777216)]
    [long]$MaxRuleAddresses = 256,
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

function ConvertTo-Number {
    param([string]$Address)
    $b = ([System.Net.IPAddress]::Parse($Address)).GetAddressBytes()
    [long]$b[0] * 16777216 + [long]$b[1] * 65536 + [long]$b[2] * 256 + [long]$b[3]
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$rows = [System.Collections.Generic.List[object]]::new()
foreach ($server in @(Get-AzSqlServer)) {
    $name = $server.ServerName; $group = $server.ResourceGroupName
    $critical = [System.Collections.Generic.List[string]]::new()
    $warn = [System.Collections.Generic.List[string]]::new()
    $fixes = [System.Collections.Generic.List[string]]::new()

    if ($server.MinimalTlsVersion -and $server.MinimalTlsVersion -notin '1.2', '1.3') { $critical.Add("minimum TLS $($server.MinimalTlsVersion)"); $fixes.Add('Set minimum TLS to 1.2 (Networking > Connectivity).') }
    if (-not $server.MinimalTlsVersion) { $warn.Add('minimum TLS not set (all versions accepted)'); $fixes.Add('Set minimum TLS to 1.2.') }
    if ($server.PublicNetworkAccess -ne 'Disabled') { $warn.Add('public network access on'); $fixes.Add('Use a private endpoint and disable public network access when clients allow it.') }

    try {
        $audit = Get-AzSqlServerAudit -ResourceGroupName $group -ServerName $name
        $targets = @('BlobStorageTargetState', 'LogAnalyticsTargetState', 'EventHubTargetState' | Where-Object { [string]$audit.$_ -eq 'Enabled' })
        if ($targets.Count -eq 0) { $critical.Add('server auditing off'); $fixes.Add('Turn on server auditing to Log Analytics or storage so logins and queries can be investigated.') }
    } catch { $warn.Add("auditing unknown: $($_.Exception.Message)") }

    try {
        $admin = Get-AzSqlServerActiveDirectoryAdministrator -ResourceGroupName $group -ServerName $name
        if (-not $admin) { $warn.Add('no Microsoft Entra administrator'); $fixes.Add('Set a Microsoft Entra admin group so access can be managed and SQL logins phased out.') }
    } catch { $warn.Add("Entra administrator unknown: $($_.Exception.Message)") }

    try {
        foreach ($rule in @(Get-AzSqlServerFirewallRule -ResourceGroupName $group -ServerName $name)) {
            $start = ConvertTo-Number $rule.StartIpAddress
            $end = ConvertTo-Number $rule.EndIpAddress
            $size = $end - $start + 1
            $ruleStatus = $null; $finding = ''; $ruleFix = ''
            if ($start -eq 0 -and $end -eq 0) {
                $ruleStatus = 'WARN'; $finding = 'Allow Azure services and resources (any Azure tenant)'
                $ruleFix = 'Turn off "Allow Azure services" and use private endpoints or VNet rules: it admits traffic from every Azure customer.'
            } elseif ($size -ge 2147483648) {
                $ruleStatus = 'CRITICAL'; $finding = "open to the Internet ($($rule.StartIpAddress) - $($rule.EndIpAddress))"
                $ruleFix = 'Delete this rule; allow only the client IP ranges that need access.'
            } elseif ($size -gt $MaxRuleAddresses) {
                $ruleStatus = 'WARN'; $finding = "wide range: $size addresses"
                $ruleFix = 'Narrow the range to the clients that need access.'
            }
            if ($ruleStatus) {
                if ($ruleStatus -eq 'CRITICAL') { $critical.Add("firewall rule $($rule.FirewallRuleName) open to the Internet") }
                $rows.Add([pscustomobject]@{ Server = $name; ResourceGroup = $group; Item = "Firewall rule $($rule.FirewallRuleName)"; Finding = $finding; Status = $ruleStatus; Fix = $ruleFix })
            }
        }
    } catch { $warn.Add("firewall rules unknown: $($_.Exception.Message)") }

    $status = if ($critical.Count) { 'CRITICAL' } elseif (@($warn | Where-Object { $_ -like '*unknown:*' }).Count) { 'UNKNOWN' } elseif ($warn.Count) { 'WARN' } else { 'OK' }
    $rows.Add([pscustomobject]@{ Server = $name; ResourceGroup = $group; Item = 'Server settings'; Finding = (@($critical) + @($warn)) -join '; '; Status = $status; Fix = $fixes -join ' ' })
}
$result = $rows.ToArray()
Export-Report -Rows $result -Title "Azure SQL server security: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$result
