<#
.SYNOPSIS
    Finds users whose strongest sign-in method is weak: no MFA, or phone (SMS/voice) only, and admins
    without a phishing-resistant method.

.DESCRIPTION
    Read-only. Get-MfaRegistrationReport.ps1 answers "who has MFA at all". This script answers the next
    question: "how strong is it?". It sorts each user's registered methods into three tiers and
    reports the gaps that matter:

      phishing-resistant  FIDO2 security key, passkey, Windows Hello for Business, platform credential
      app                 Microsoft Authenticator (push or passwordless), software or hardware OATH code
      phone               SMS or voice call to a mobile, alternate or office phone

    Verdicts:
      CRITICAL  admin with no MFA or phone only; any user with no MFA method
      WARN      user whose only method is phone; admin without a phishing-resistant method
    Only findings are returned.

.PARAMETER IncludeGuests
    Also check guest accounts.

.PARAMETER CsvPath
    Optional path for a CSV copy of the findings.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the findings.

.EXAMPLE
    .\Get-WeakAuthMethodReport.ps1 | Where-Object IsAdmin

.EXAMPLE
    .\Get-WeakAuthMethodReport.ps1 -HtmlReport .\auth-methods.html

.NOTES
    Module: Microsoft.Graph.Reports (reports/authenticationMethods/userRegistrationDetails).
    Delegated scope: AuditLog.Read.All. Role: Reports Reader, Security Reader or Global Reader.
    Needs Microsoft Entra ID P1 or P2. The data is a daily summary, so a method registered today
    may not show until tomorrow. IsAdmin covers built-in admin roles only.
    Verified against Microsoft Learn: the userRegistrationDetails properties. Not verified: Learn
    gives only examples of methodsRegistered values, so the tier lists below are based on the
    documented method names; an unknown value is shown in Methods and treated as not strong.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [switch]$IncludeGuests,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Reports } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Reports -Scope CurrentUser' }
$scopes = @('AuditLog.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$phishingResistant = 'fido2', 'windowsHelloForBusiness', 'passKeyDeviceBound', 'passKeyDeviceBoundAuthenticator',
    'passKeyDeviceBoundWindowsHello', 'macOsSecureEnclaveKey', 'x509Certificate'
$appMethods = 'microsoftAuthenticatorPush', 'microsoftAuthenticatorPasswordless', 'softwareOneTimePasscode', 'hardwareOneTimePasscode'
$phoneMethods = 'mobilePhone', 'alternateMobilePhone', 'officePhone'

$details = @(Get-MgReportAuthenticationMethodUserRegistrationDetail -All)
if (-not $IncludeGuests) { $details = @($details | Where-Object { $_.UserType -ne 'guest' }) }
if (-not $details.Count) { Write-Warning 'No registration details were returned, so nothing was checked. Check your role and licence.' }

$rows = foreach ($user in $details) {
    $methods = @($user.MethodsRegistered | Where-Object { $_ })
    $tier = if (@($methods | Where-Object { $_ -in $phishingResistant }).Count) { 'phishing-resistant' }
        elseif (@($methods | Where-Object { $_ -in $appMethods }).Count) { 'app' }
        elseif (@($methods | Where-Object { $_ -in $phoneMethods }).Count) { 'phone' }
        else { 'none' }

    $status = $null; $finding = ''; $hint = ''
    if ($user.IsAdmin -and $tier -in 'none', 'phone') {
        $status = 'CRITICAL'; $finding = "Admin with $tier MFA"
        $hint = 'Register a FIDO2 key or passkey now; require phishing-resistant strength for admin roles in Conditional Access.'
    } elseif ($tier -eq 'none') {
        $status = 'CRITICAL'; $finding = 'No MFA method registered'
        $hint = 'Require MFA registration (registration campaign or Conditional Access) and follow up with the user.'
    } elseif ($tier -eq 'phone') {
        $status = 'WARN'; $finding = 'Only SMS or voice registered'
        $hint = 'Move the user to Microsoft Authenticator or a passkey; SMS can be phished and SIM-swapped.'
    } elseif ($user.IsAdmin -and $tier -ne 'phishing-resistant') {
        $status = 'WARN'; $finding = 'Admin without a phishing-resistant method'
        $hint = 'Register a FIDO2 key, passkey or Windows Hello for Business for this admin.'
    }
    if (-not $status) { continue }

    [pscustomobject]@{
        Status            = $status
        UserPrincipalName = $user.UserPrincipalName
        DisplayName       = $user.UserDisplayName
        IsAdmin           = [bool]$user.IsAdmin
        StrongestTier     = $tier
        Methods           = $methods -join ';'
        Finding           = $finding
        Hint              = $hint
    }
}
$rows = @($rows | Sort-Object @{ Expression = { $_.Status -eq 'CRITICAL' }; Descending = $true }, @{ Expression = 'IsAdmin'; Descending = $true }, UserPrincipalName)

Write-Host ("Checked {0} user(s): {1} CRITICAL, {2} WARN." -f $details.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Weak authentication methods</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Weak authentication methods</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
