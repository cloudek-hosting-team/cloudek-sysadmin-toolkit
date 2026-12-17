<#
.SYNOPSIS
    Finds enabled user accounts with weak password settings: password not required, reversible
    encryption, DES-only, password never expires and very old passwords.

.DESCRIPTION
    Read-only. One row per account with at least one finding:
      CRITICAL  PASSWD_NOTREQD (the account may have an empty password)
      CRITICAL  reversible encryption allowed (the password is stored in a recoverable form)
      CRITICAL  privileged account (adminCount=1) with a password older than -MaxPasswordAgeDays
      WARN      USE_DES_KEY_ONLY
      WARN      password never expires
      WARN      password older than -MaxPasswordAgeDays
      INFO      password never set (pwdLastSet = 0, must change at next logon)
    Accounts with an SPN are covered in more depth by Get-SpnServiceAccounts.ps1.

.PARAMETER MaxPasswordAgeDays
    Age that counts as old. Default 365.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdPasswordHygiene.ps1 | Group-Object Status

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(30, 3650)]
    [int]$MaxPasswordAgeDays = 365,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$users = Get-ADUser -Filter 'Enabled -eq $true' -Properties userAccountControl, pwdLastSet, PasswordLastSet, adminCount, whenCreated @splat

$results = foreach ($user in $users) {
    $uac = Get-AdValue $user 'userAccountControl'
    $privileged = (Get-AdValue $user 'adminCount') -eq 1
    $age = Get-AdDaysSince (Get-AdValue $user 'PasswordLastSet')
    $findings = [System.Collections.Generic.List[string]]::new()
    $fixes = [System.Collections.Generic.List[string]]::new()
    $level = 'OK'
    $raise = { param($to) if ($script:AdStatusRank[$to] -lt $script:AdStatusRank[$level]) { $to } else { $level } }

    if (Test-AdUacFlag $uac 'PasswordNotRequired') { $findings.Add('password not required'); $fixes.Add('Set-ADUser -PasswordNotRequired $false, then set a password'); $level = & $raise 'CRITICAL' }
    if (Test-AdUacFlag $uac 'EncryptedTextPwdAllowed') { $findings.Add('reversible encryption'); $fixes.Add('clear "Store password using reversible encryption" and reset the password'); $level = & $raise 'CRITICAL' }
    if (Test-AdUacFlag $uac 'UseDesKeyOnly') { $findings.Add('DES only'); $fixes.Add('clear "Use only Kerberos DES encryption types"'); $level = & $raise 'WARN' }
    if (Test-AdUacFlag $uac 'DontExpirePassword') { $findings.Add('password never expires'); $fixes.Add('use a gMSA for services, or remove "Password never expires" for people'); $level = & $raise 'WARN' }
    if ("$(Get-AdValue $user 'pwdLastSet')" -eq '0') { $findings.Add('password never set / must change'); $level = & $raise 'INFO' }
    elseif ($null -ne $age -and $age -gt $MaxPasswordAgeDays) {
        $findings.Add("password $age days old")
        $fixes.Add('rotate the password')
        $level = if ($privileged) { & $raise 'CRITICAL' } else { & $raise 'WARN' }
    }
    if ($findings.Count -eq 0) { continue }
    [pscustomobject]@{
        Account         = $user.SamAccountName
        Privileged      = $privileged
        PasswordAgeDays = $age
        Findings        = $findings -join '; '
        Status          = $level
        Fix             = ($fixes | Select-Object -Unique) -join '; '
    }
}

Export-AdReport -InputObject $results -Title 'Password hygiene' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
