<#
.SYNOPSIS
    Reports guest accounts that never accepted their invitation or have not signed in recently.

.DESCRIPTION
    Read-only. Lists guests with their invitation state and last sign-in, for an access review.
    Nothing is blocked or removed.

.PARAMETER DaysInactive
    Flag guests with no sign-in for this many days. Default 90.

.EXAMPLE
    .\Get-GuestAccountReport.ps1 | Where-Object Finding

.NOTES
    Needs the Microsoft.Graph.Users module, permissions User.Read.All and AuditLog.Read.All, and a
    tenant licence that exposes sign-in activity (Microsoft Entra ID P1 or higher).
    Status: linted and tested with stubbed Graph cmdlets; not yet run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 730)]
    [int]$DaysInactive = 90
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Users
Connect-MgGraph -Scopes 'User.Read.All', 'AuditLog.Read.All' -NoWelcome | Out-Null

$cutoff = (Get-Date).AddDays(-$DaysInactive)
$properties = 'DisplayName', 'Mail', 'CreatedDateTime', 'AccountEnabled', 'ExternalUserState', 'SignInActivity'
Get-MgUser -All -Filter "userType eq 'Guest'" -Property $properties | ForEach-Object {
    $last = if ($_.SignInActivity) { $_.SignInActivity.LastSignInDateTime } else { $null }
    $finding = if ($_.ExternalUserState -eq 'PendingAcceptance') { 'invitation not accepted' }
    elseif (-not $last) { 'no sign-in recorded' }
    elseif ($last -lt $cutoff) { 'inactive' }
    else { '' }
    [pscustomobject]@{
        DisplayName = $_.DisplayName
        Mail        = $_.Mail
        Enabled     = $_.AccountEnabled
        Invitation  = $_.ExternalUserState
        Created     = $_.CreatedDateTime
        LastSignIn  = $last
        Finding     = $finding
    }
}
