<#
.SYNOPSIS
    Summarises Conditional Access policies: state, who is included or excluded, and what is required.

.DESCRIPTION
    Read-only. One row per policy so that report-only policies, broad exclusions and missing MFA
    requirements stand out. It does not judge whether your design is complete.

.EXAMPLE
    .\Get-ConditionalAccessSummary.ps1 | Format-Table -AutoSize

.NOTES
    Needs the Microsoft.Graph.Identity.SignIns module and the Policy.Read.All permission.
    Status: linted and tested with stubbed Graph cmdlets; not yet run against a live tenant.
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Identity.SignIns
Connect-MgGraph -Scopes 'Policy.Read.All' -NoWelcome | Out-Null

Get-MgIdentityConditionalAccessPolicy -All | ForEach-Object {
    $users = $_.Conditions.Users
    $controls = @($_.GrantControls.BuiltInControls | Where-Object { $_ })
    [pscustomobject]@{
        Policy         = $_.DisplayName
        State          = $_.State
        IncludeUsers   = (@($users.IncludeUsers) -join ';')
        IncludeRoles   = @($users.IncludeRoles | Where-Object { $_ }).Count
        ExcludedUsers  = @($users.ExcludeUsers | Where-Object { $_ }).Count
        ExcludedGroups = @($users.ExcludeGroups | Where-Object { $_ }).Count
        ClientApps     = (@($_.Conditions.ClientAppTypes) -join ';')
        Requires       = ($controls -join ';')
        AuthStrength   = $_.GrantControls.AuthenticationStrength.DisplayName
        Enforced       = $_.State -eq 'enabled'
    }
}
