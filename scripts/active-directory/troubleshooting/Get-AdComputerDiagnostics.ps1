<#
.SYNOPSIS
    Quick diagnosis of a computer account: enabled, machine password age, last logon, operating
    system support, DNS, reachability, duplicate SPNs, delegation and LAPS.

.DESCRIPTION
    Read-only. Use it when a computer shows "The trust relationship between this workstation and
    the primary domain failed", Kerberos errors, or GPOs not applying. Verdicts:
      CRITICAL  disabled; DNS host name does not resolve; an SPN of this computer is also
                registered on another account (Kerberos fails with KRB_AP_ERR_MODIFIED);
                unconstrained delegation on a non-DC;
      WARN      machine password older than 60 days; no logon in 90 days; OS out of support or
                ending within a year; no LAPS password recorded;
      INFO      reachability on TCP 135 and 445 from here, OU, operating system.

.PARAMETER Identity
    Computer name (sAMAccountName without $ is fine).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdComputerDiagnostics.ps1 -Identity srv01

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9\-\.\$]{1,255}$')]
    [string]$Identity,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$area = 'Troubleshooting'
$schema = (Get-ADRootDSE @splat).schemaNamingContext
$lapsAttributes = @(Get-ADObject -SearchBase $schema -LDAPFilter '(|(lDAPDisplayName=msLAPS-PasswordExpirationTime)(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime))' -Properties lDAPDisplayName @splat | ForEach-Object { "$($_.lDAPDisplayName)" })
$properties = @('Enabled', 'PasswordLastSet', 'LastLogonTimestamp', 'OperatingSystem', 'OperatingSystemVersion', 'DNSHostName', 'servicePrincipalName', 'userAccountControl') + $lapsAttributes
$computer = Get-ADComputer -Identity ($Identity.TrimEnd('$')) -Properties $properties @splat
$name = $computer.Name
$results = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Check, [string]$Status, $Detail, [string]$Fix = '') { $results.Add((Write-AdFinding -Area $area -Check $Check -Target $name -Status $Status -Detail "$Detail" -Fix $Fix)) }

$enabled = [bool](Get-AdValue $computer 'Enabled')
Add-Check 'Enabled' $(if ($enabled) { 'OK' } else { 'CRITICAL' }) $enabled $(if (-not $enabled) { 'Enable the account or rejoin the computer.' } else { '' })
Add-Check 'Location' 'INFO' (Get-AdParentDn -DistinguishedName $computer.DistinguishedName)

$age = Get-AdDaysSince (Get-AdValue $computer 'PasswordLastSet')
Add-Check 'Machine password age' $(if ($null -eq $age -or $age -gt 60) { 'WARN' } else { 'OK' }) "$age days" $(if ($null -eq $age -or $age -gt 60) { 'Old machine password: the computer is offline, was restored from an old snapshot, or its secure channel is broken (Test-AdSecureChannel.ps1).' } else { '' })
$last = ConvertFrom-AdFileTime (Get-AdValue $computer 'LastLogonTimestamp')
Add-Check 'Last logon (replicated)' $(if (-not $last -or $last -lt (Get-Date).AddDays(-90)) { 'WARN' } else { 'OK' }) $(if ($last) { $last } else { 'never' })

$life = Get-AdOsLifecycle -OperatingSystem "$(Get-AdValue $computer 'OperatingSystem')"
Add-Check 'Operating system' $(if ($life.Status -in 'CRITICAL', 'WARN') { 'WARN' } else { 'INFO' }) ("{0} {1}; support ends {2}" -f (Get-AdValue $computer 'OperatingSystem'), (Get-AdValue $computer 'OperatingSystemVersion'), $life.SupportEnds)

$dnsName = "$(Get-AdValue $computer 'DNSHostName')"
if ($dnsName) {
    try {
        $a = @(Resolve-AdDnsRecord -Name $dnsName -Type A | Where-Object { Get-AdValue $_ 'IPAddress' })
        Add-Check 'DNS' $(if ($a.Count) { 'OK' } else { 'CRITICAL' }) $(if ($a.Count) { ($a | ForEach-Object { $_.IPAddress }) -join ', ' } else { "$dnsName does not resolve" }) $(if (-not $a.Count) { 'Register the computer in DNS (ipconfig /registerdns on it).' } else { '' })
        if ($a.Count) {
            foreach ($port in 135, 445) { Add-Check "TCP $port from here" 'INFO' $(if (Test-AdTcpPort -ComputerName $dnsName -Port $port) { 'open' } else { 'closed or filtered' }) }
        }
    }
    catch { Add-Check 'DNS' 'UNKNOWN' $_.Exception.Message }
}
else { Add-Check 'DNS' 'WARN' 'dNSHostName not set' 'The computer has never updated its DNS host name in AD.' }

foreach ($spn in @(Get-AdValue $computer 'servicePrincipalName' | Where-Object { $_ })) {
    $escaped = "$spn" -replace '\\', '\5c' -replace '\*', '\2a' -replace '\(', '\28' -replace '\)', '\29'
    $owners = @(Get-ADObject -LDAPFilter "(servicePrincipalName=$escaped)" @splat | Where-Object { $_.DistinguishedName -ne $computer.DistinguishedName })
    if ($owners.Count) { Add-Check 'Duplicate SPN' 'CRITICAL' "$spn also on $($owners[0].DistinguishedName)" 'Remove the SPN from the wrong account (setspn -D).' }
}
$uac = Get-AdValue $computer 'userAccountControl'
if ((Test-AdUacFlag $uac 'TrustedForDelegation') -and -not (Test-AdUacFlag $uac 'ServerTrustAccount')) { Add-Check 'Unconstrained delegation' 'CRITICAL' 'enabled' 'Use constrained delegation instead.' }

if ($lapsAttributes.Count -and -not (Test-AdUacFlag $uac 'ServerTrustAccount')) {
    $has = @($lapsAttributes | Where-Object { Get-AdValue $computer $_ }).Count -gt 0
    Add-Check 'LAPS' $(if ($has) { 'OK' } else { 'WARN' }) $(if ($has) { 'password recorded' } else { 'no LAPS password recorded' }) $(if (-not $has) { 'Check the LAPS policy applies to this computer.' } else { '' })
}

Export-AdReport -InputObject $results -Title "Computer diagnostics: $name" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
