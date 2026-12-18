<#
.SYNOPSIS
    Checks the tenant-wide controls that allow or stop automatic forwarding of mail to the internet:
    outbound spam policies, remote domains and transport rules.

.DESCRIPTION
    Read-only. Get-MailForwardingReport.ps1 and Get-SuspiciousInboxRule.ps1 look inside mailboxes.
    This script looks at the switches that decide whether that forwarding actually leaves the
    tenant:

      Outbound spam filter policies   AutoForwardingMode: Automatic (now the same as Off), On, Off
      Remote domains                  AutoForwardEnabled on the default (*) and other remote domains
      Transport rules                 enabled rules that redirect, copy or blind-copy mail to
                                      addresses outside your accepted domains

    The most restrictive setting wins: a remote domain that allows forwarding does not override an
    outbound policy set to Off.

    Verdicts:
      CRITICAL  an outbound policy allows forwarding (On); an enabled transport rule sends copies
                to an external address
      WARN      the default remote domain allows auto-forwarding (harmless only while every
                outbound policy blocks it); an enabled rule redirects or copies internally
      OK        forwarding is blocked

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-ExternalForwardingControl.ps1

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-HostedOutboundSpamFilterPolicy, Get-RemoteDomain,
    Get-TransportRule, Get-AcceptedDomain). Role: View-Only Organization Management or Global Reader.
    Not verified on Microsoft Learn: the Get-HostedOutboundSpamFilterPolicy page lists no output
    properties; AutoForwardingMode and its values (Automatic, On, Off) come from
    Set-HostedOutboundSpamFilterPolicy and Microsoft's outbound spam documentation. Transport rule
    properties used: State, RedirectMessageTo, BlindCopyTo, CopyTo, AddToRecipients.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$domains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLowerInvariant() })
function Test-External([string]$Address) {
    if ($Address -match '@([A-Za-z0-9.\-]+)') { return $Matches[1].ToLowerInvariant() -notin $domains }
    $false
}

$rows = [System.Collections.Generic.List[object]]::new()

foreach ($policy in @(Get-HostedOutboundSpamFilterPolicy)) {
    $mode = "$($policy.AutoForwardingMode)"
    $status = if ($mode -eq 'On') { 'CRITICAL' } else { 'OK' }
    $rows.Add([pscustomobject]@{ Status = $status; Control = 'Outbound spam policy'; Name = $policy.Name; Setting = "AutoForwardingMode = $mode"
            Hint = $(if ($status -eq 'OK') { '' } else { 'Set AutoForwardingMode to Off, and allow forwarding only for named senders through a separate custom policy.' }) })
}

foreach ($domain in @(Get-RemoteDomain)) {
    $allowed = [bool]$domain.AutoForwardEnabled
    $isDefault = "$($domain.DomainName)" -eq '*'
    $status = if ($allowed -and $isDefault) { 'WARN' } else { 'OK' }
    $rows.Add([pscustomobject]@{ Status = $status; Control = 'Remote domain'; Name = "$($domain.Name) ($($domain.DomainName))"; Setting = "AutoForwardEnabled = $allowed"
            Hint = $(if ($status -eq 'OK') { '' } else { 'Turn off auto-forwarding on the default remote domain as a second layer behind the outbound policy.' }) })
}

foreach ($rule in @(Get-TransportRule | Where-Object { "$($_.State)" -eq 'Enabled' })) {
    $targets = @(@($rule.RedirectMessageTo) + @($rule.BlindCopyTo) + @($rule.CopyTo) + @($rule.AddToRecipients) | Where-Object { $_ } | ForEach-Object { "$_" })
    if (-not $targets.Count) { continue }
    $external = @($targets | Where-Object { Test-External $_ })
    $status = if ($external.Count) { 'CRITICAL' } else { 'WARN' }
    $rows.Add([pscustomobject]@{ Status = $status; Control = 'Transport rule'; Name = $rule.Name; Setting = "Sends copies to: $($targets -join ', ')"
            Hint = $(if ($external.Count) { 'A mail flow rule copies mail outside the organisation: confirm it is approved (journaling or archiving) or disable it.' } else { 'Confirm the rule is still needed and who owns it.' }) })
}

$outbound = @($rows | Where-Object Control -eq 'Outbound spam policy')
if ($outbound.Count -and -not @($outbound | Where-Object Status -ne 'OK').Count) {
    Write-Host 'OK: every outbound spam policy blocks automatic external forwarding.'
}
Write-Host ("{0} CRITICAL, {1} WARN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>External forwarding controls</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>External forwarding controls</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
