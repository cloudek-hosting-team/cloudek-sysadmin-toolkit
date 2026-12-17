<#
.SYNOPSIS
    Quick diagnosis of a user who cannot sign in: account state, password, lockout per DC, logon
    restrictions, group count and Kerberos token size.

.DESCRIPTION
    Read-only. Checks in one go:
      disabled, locked out, account expired, password expired / must change     CRITICAL / WARN
      bad password count and last logon on each DC (lastLogon is not replicated)
      password last set, expiry date (msDS-UserPasswordExpiryTimeComputed), resultant PSO
      logon workstation and logon hour restrictions, smart card required, Protected Users member
      transitive security groups (tokenGroups) and an upper-bound Kerberos token size estimate
      (1200 + 40 x groups, from Microsoft's MaxTokenSize guidance) against the 48000-byte default.

.PARAMETER Identity
    sAMAccountName, UPN or distinguished name of the user.

.PARAMETER SkipPerDc
    Do not query every DC for badPwdCount / lastLogon (faster in large domains).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdUserDiagnostics.ps1 -Identity jsmith

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$Identity,
    [switch]$SkipPerDc,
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
$properties = 'Enabled', 'LockedOut', 'lockoutTime', 'AccountExpirationDate', 'PasswordExpired', 'PasswordLastSet', 'PasswordNeverExpires', 'pwdLastSet',
'msDS-UserPasswordExpiryTimeComputed', 'msDS-ResultantPSO', 'LastLogonDate', 'logonHours', 'userWorkstations', 'userAccountControl', 'UserPrincipalName', 'tokenGroups', 'sIDHistory', 'whenCreated'
$user = Get-ADUser -Identity $Identity -Properties $properties @splat
$name = $user.SamAccountName
$results = [System.Collections.Generic.List[object]]::new()
function Add-Check([string]$Check, [string]$Status, $Detail, [string]$Fix = '') { $results.Add((Write-AdFinding -Area $area -Check $Check -Target $name -Status $Status -Detail "$Detail" -Fix $Fix)) }

$enabled = [bool](Get-AdValue $user 'Enabled')
Add-Check 'Enabled' $(if ($enabled) { 'OK' } else { 'CRITICAL' }) $enabled $(if (-not $enabled) { 'Enable the account if the user should have access.' } else { '' })
$locked = [bool](Get-AdValue $user 'LockedOut')
Add-Check 'Locked out' $(if ($locked) { 'CRITICAL' } else { 'OK' }) $(if ($locked) { "since $(ConvertFrom-AdFileTime (Get-AdValue $user 'lockoutTime'))" } else { 'no' }) $(if ($locked) { 'Find the source with Find-AdAccountLockoutSource.ps1 before unlocking.' } else { '' })
$expires = Get-AdValue $user 'AccountExpirationDate'
Add-Check 'Account expiry' $(if ($expires -and $expires -lt (Get-Date)) { 'CRITICAL' } else { 'OK' }) $(if ($expires) { $expires } else { 'never' }) $(if ($expires -and $expires -lt (Get-Date)) { 'Extend the account expiry date.' } else { '' })

$mustChange = "$(Get-AdValue $user 'pwdLastSet')" -eq '0'
$expired = [bool](Get-AdValue $user 'PasswordExpired')
Add-Check 'Password' $(if ($expired -and -not $mustChange) { 'CRITICAL' } elseif ($mustChange) { 'WARN' } else { 'OK' }) ("last set {0}; expires {1}; never expires {2}{3}" -f (Get-AdValue $user 'PasswordLastSet'), (ConvertFrom-AdFileTime (Get-AdValue $user 'msDS-UserPasswordExpiryTimeComputed')), (Get-AdValue $user 'PasswordNeverExpires'), $(if ($mustChange) { '; must change at next logon' } else { '' })) $(if ($expired -or $mustChange) { 'The user must change the password (remote users over VPN may need help to do this).' } else { '' })
$pso = Get-AdValue $user 'msDS-ResultantPSO'
if ($pso) { Add-Check 'Password policy' 'INFO' "Fine-grained policy: $(("$pso" -split ',')[0] -replace '^CN=')" }

$workstations = "$(Get-AdValue $user 'userWorkstations')"
if ($workstations) { Add-Check 'Logon workstations' 'WARN' $workstations 'The user can sign in only on these computers (NetBIOS names).' }
$hours = Get-AdValue $user 'logonHours'
if ($hours -and @($hours | Where-Object { $_ -ne 255 }).Count -gt 0) { Add-Check 'Logon hours' 'WARN' 'Restricted' 'Logon outside the allowed hours fails with 0xC000006F.' }
$uac = Get-AdValue $user 'userAccountControl'
if (Test-AdUacFlag $uac 'SmartcardRequired') { Add-Check 'Smart card required' 'INFO' 'yes' 'Password sign-in will fail.' }

try {
    $domainSid = (Get-ADDomain @splat).DomainSID.Value
    $protected = @(Get-ADGroupMember -Identity "$domainSid-525" -Recursive @splat | Where-Object { $_.DistinguishedName -eq $user.DistinguishedName }).Count -gt 0
    if ($protected) { Add-Check 'Protected Users member' 'INFO' 'yes' 'NTLM, delegation and cached logons do not work for this account.' }
}
catch { Write-Verbose 'Protected Users not readable.' }

$groups = @(Get-AdValue $user 'tokenGroups').Count
$sidHistory = @(Get-AdValue $user 'sIDHistory' | Where-Object { $_ }).Count
$estimate = 1200 + 40 * ($groups + $sidHistory)
Add-Check 'Kerberos token size (upper bound)' $(if ($estimate -gt 48000 -or $groups -gt 1000) { 'CRITICAL' } elseif ($estimate -gt 24000) { 'WARN' } else { 'OK' }) ("{0} groups, {1} SID history, about {2} bytes" -f $groups, $sidHistory, $estimate) $(if ($estimate -gt 24000) { 'Large tokens cause HTTP 400 and logon failures: reduce group nesting and SID history.' } else { '' })

if (-not $SkipPerDc) {
    foreach ($dc in (Get-AdDomainControllerName -Server $Server)) {
        try {
            $perDc = Get-ADUser -Identity $user.DistinguishedName -Server $dc -Properties badPwdCount, badPasswordTime, lastLogon
            $bad = [int](Get-AdValue $perDc 'badPwdCount')
            Add-Check "On $dc" $(if ($bad -gt 0) { 'WARN' } else { 'OK' }) ("badPwdCount {0} (last {1}); lastLogon {2}" -f $bad, (ConvertFrom-AdFileTime (Get-AdValue $perDc 'badPasswordTime')), (ConvertFrom-AdFileTime (Get-AdValue $perDc 'lastLogon')))
        }
        catch { Add-Check "On $dc" 'UNKNOWN' $_.Exception.Message }
    }
}

Export-AdReport -InputObject $results -Title "User diagnostics: $name" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
