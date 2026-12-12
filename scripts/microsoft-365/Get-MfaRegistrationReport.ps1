<#
.SYNOPSIS
    Reports which Microsoft 365 users have not registered multifactor authentication.

.DESCRIPTION
    Read-only. Uses Microsoft Graph (reports/authenticationMethods/userRegistrationDetails) to list
    each user's MFA registration state, default method and whether they are an admin. Writes a CSV
    and prints a summary. Nothing in the tenant is changed.

.PARAMETER OutputCsv
    CSV path. Default: MfaRegistration_<timestamp>.csv in the current folder.

.EXAMPLE
    .\Get-MfaRegistrationReport.ps1

.NOTES
    Needs the Microsoft.Graph.Reports module and delegated permission AuditLog.Read.All
    (and Reports.Read.All). Sign in with an account that has the Reports Reader or
    Security Reader role. Status: syntax-checked and linted; run it on a test tenant first.
    The CSV contains user names and addresses: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [string]$OutputCsv = ("MfaRegistration_{0}.csv" -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Reports)) {
    throw 'Install the module first: Install-Module Microsoft.Graph.Reports -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Reports
Connect-MgGraph -Scopes 'AuditLog.Read.All', 'Reports.Read.All' -NoWelcome | Out-Null

$details = Get-MgReportAuthenticationMethodUserRegistrationDetail -All

$rows = $details | ForEach-Object {
    [pscustomobject]@{
        User             = $_.UserPrincipalName
        DisplayName      = $_.UserDisplayName
        IsAdmin          = $_.IsAdmin
        MfaRegistered    = $_.IsMfaRegistered
        MfaCapable       = $_.IsMfaCapable
        DefaultMethod    = $_.DefaultMfaMethod
        Methods          = (@($_.MethodsRegistered) -join ';')
        PasswordlessCapable = $_.IsPasswordlessCapable
    }
}

$rows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8

$total = @($rows).Count
$noMfa = @($rows | Where-Object { -not $_.MfaRegistered })
$adminNoMfa = @($noMfa | Where-Object { $_.IsAdmin })
Write-Host ("Users: {0} | without MFA: {1} | admins without MFA: {2}" -f $total, $noMfa.Count, $adminNoMfa.Count)
if ($adminNoMfa.Count -gt 0) {
    Write-Warning 'Admins without MFA (fix first):'
    $adminNoMfa | Select-Object User, DisplayName | Format-Table -AutoSize
}
Write-Host "Report written to $OutputCsv (private: contains user data)"
Disconnect-MgGraph | Out-Null
