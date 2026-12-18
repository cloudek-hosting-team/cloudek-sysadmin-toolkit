<#
.SYNOPSIS
    Checks LDAP signing and LDAP channel binding on every domain controller and shows whether
    clients still use unsigned or clear-text binds.

.DESCRIPTION
    Read-only. Unsigned LDAP binds and LDAPS without channel binding allow relay attacks.
    Registry values under HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters:
      LDAPServerIntegrity        2 = require signing (OK); 1 or not set = negotiate (WARN)
      LdapEnforceChannelBinding  2 = always (OK); 1 = when supported (INFO, Microsoft's
                                 compatibility setting); 0 or not set = never (WARN)
    Directory Service events in the last -Days days:
      2887  daily summary of unsigned / clear-text binds the DC still accepted (WARN)
      2889  one event per unsigned bind with the client address (logged only when
            "16 LDAP Interface Events" diagnostics is set to 2): client list shown.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Days
    How far back to read events. Default 7.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdLdapSigning.ps1 -HtmlReport .\ldap-signing.html

.NOTES
    Minimum rights: local administrator on the DCs (registry over CIM) and Event Log Readers.
    Roll out: find clients with event 2889, fix them, then require signing via the GPO
    "Domain controller: LDAP server signing requirements".
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 90)]
    [int]$Days = 7,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$key = 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters'
$area = 'Security'
$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $signing = Get-AdRegistryValue -ComputerName $dc -Key $key -Name 'LDAPServerIntegrity'
        Write-AdFinding -Area $area -Check 'LDAP server signing' -Target $dc -Status $(if ($signing -eq 2) { 'OK' } else { 'WARN' }) -Detail $(if ($null -eq $signing) { 'not set (negotiate)' } else { "$signing" }) -Fix $(if ($signing -ne 2) { 'Find unsigned clients (event 2889), fix them, then set "Domain controller: LDAP server signing requirements" to Require signing.' } else { '' })

        $binding = Get-AdRegistryValue -ComputerName $dc -Key $key -Name 'LdapEnforceChannelBinding'
        $status = switch ("$binding") { '2' { 'OK' } '1' { 'INFO' } default { 'WARN' } }
        Write-AdFinding -Area $area -Check 'LDAP channel binding' -Target $dc -Status $status -Detail $(if ($null -eq $binding) { 'not set' } else { "$binding" }) -Fix $(if ($status -eq 'WARN') { 'Set "Domain controller: LDAP server channel binding token requirements" to "When supported", then "Always" once clients are updated.' } else { '' })
    }
    catch { Write-AdFinding -Area $area -Check 'LDAP signing registry' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $summary = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'Directory Service'; Id = 2887; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 10)
        if ($summary.Count -gt 0) {
            Write-AdFinding -Area $area -Check 'Unsigned LDAP binds (2887)' -Target $dc -Status 'WARN' -Detail "$($summary.Count) daily summary event(s) in $Days days; latest $($summary[0].TimeCreated)" -Fix 'Enable LDAP interface diagnostics (NTDS\Diagnostics "16 LDAP Interface Events" = 2) for a few days to log event 2889 with client addresses.'
        }
        else { Write-AdFinding -Area $area -Check 'Unsigned LDAP binds (2887)' -Target $dc -Status 'OK' -Detail "No event 2887 in $Days days." }

        $perClient = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'Directory Service'; Id = 2889; StartTime = (Get-Date).AddDays(-$Days) } -MaxEvents 500)
        if ($perClient.Count -gt 0) {
            $clients = @($perClient | ForEach-Object { $props = @(Get-AdValue $_ 'Properties'); if ($props.Count -ge 2) { '{0} as {1}' -f ("$($props[0].Value)" -replace ':\d+$', ''), $props[1].Value } } | Sort-Object -Unique)
            Write-AdFinding -Area $area -Check 'Unsigned LDAP clients (2889)' -Target $dc -Status 'WARN' -Detail (($clients | Select-Object -First 25) -join '; ') -Fix 'Configure these clients or applications to sign LDAP traffic or use LDAPS.'
        }
    }
    catch { Write-AdFinding -Area $area -Check 'LDAP bind events' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'LDAP signing and channel binding' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
