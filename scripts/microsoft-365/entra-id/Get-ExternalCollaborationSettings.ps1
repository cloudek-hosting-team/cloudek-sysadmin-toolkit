<#
.SYNOPSIS
    Reviews the tenant settings that control guests, external sharing and user app consent, and says
    which ones are wider than they need to be.

.DESCRIPTION
    Read-only. Get-GuestAccountReport.ps1 looks at the guest accounts you have. This script looks at the
    doors they come through:

      Entra ID authorization policy   who can invite guests, what guests can see, self-service
                                      sign-up, whether users can consent to apps or create apps
                                      and tenants
      Cross-tenant access defaults    B2B collaboration and B2B direct connect inbound defaults
      SharePoint and OneDrive         tenant sharing level, domain restrictions, resharing

    Each setting returns one row with OK, WARN or CRITICAL and a one-line fix. If a section cannot
    be read (for example no SharePoint permission), it is reported as UNKNOWN, not as safe.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-ExternalCollaborationSettings.ps1

.EXAMPLE
    .\Get-ExternalCollaborationSettings.ps1 -HtmlReport .\external-settings.html

.NOTES
    Modules: Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Sites.
    Delegated scopes: Policy.Read.All, SharePointTenantSettings.Read.All.
    Role: Global Reader (covers all three sections), or Security Reader plus SharePoint Administrator.
    Verified against Microsoft Learn: authorizationPolicy (allowInvitesFrom values, the three
    guestUserRoleId GUIDs, defaultUserRolePermissions) and sharepointSettings (sharingCapability
    and sharingDomainRestrictionMode values, SharePointTenantSettings.Read.All).
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Sites') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'Policy.Read.All', 'SharePointTenantSettings.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$rows = [System.Collections.Generic.List[object]]::new()
function Add-Row([string]$Area, [string]$Setting, $Value, [string]$Status, [string]$Hint) {
    $rows.Add([pscustomobject]@{ Status = $Status; Area = $Area; Setting = $Setting; Value = "$Value"; Hint = $(if ($Status -eq 'OK') { '' } else { $Hint }) })
}

# Entra ID authorization policy
try {
    $policy = Get-MgPolicyAuthorizationPolicy
    $area = 'Entra ID'
    $invite = "$($policy.AllowInvitesFrom)"
    Add-Row $area 'Who can invite guests' $invite $(if ($invite -eq 'everyone') { 'WARN' } else { 'OK' }) `
        'Limit invitations to admins and the Guest Inviter role, or at least to members (not guests).'

    $guestRoles = @{
        'a0b1b346-4d3e-4e8b-98f8-753987be4970' = 'Same as members'
        '10dae51f-b6af-4016-8d66-8c2a99b929b3' = 'Limited (default)'
        '2af84b1e-32c8-42b7-82bc-daa82404023b' = 'Restricted'
    }
    $guestRole = [string]$policy.GuestUserRoleId
    $guestLabel = if ($guestRoles.ContainsKey($guestRole)) { $guestRoles[$guestRole] } else { $guestRole }
    $guestStatus = switch ($guestRole) { 'a0b1b346-4d3e-4e8b-98f8-753987be4970' { 'CRITICAL' } '2af84b1e-32c8-42b7-82bc-daa82404023b' { 'OK' } default { 'WARN' } }
    Add-Row $area 'Guest directory access' $guestLabel $guestStatus 'Set guest access to "restricted": guests then see only their own directory object.'

    Add-Row $area 'Self-service sign-up for email-based subscriptions' $policy.AllowedToSignUpEmailBasedSubscriptions $(if ($policy.AllowedToSignUpEmailBasedSubscriptions) { 'WARN' } else { 'OK' }) `
        'Turn off so users cannot create unmanaged (viral) sign-ups with company addresses.'
    Add-Row $area 'Email-verified users can join the tenant' $policy.AllowEmailVerifiedUsersToJoinOrganization $(if ($policy.AllowEmailVerifiedUsersToJoinOrganization) { 'WARN' } else { 'OK' }) `
        'Turn off unless you rely on self-service sign-up.'
    Add-Row $area 'User consent for risky apps' $policy.AllowUserConsentForRiskyApps $(if ($policy.AllowUserConsentForRiskyApps) { 'CRITICAL' } else { 'OK' }) `
        'Turn off: users should never be able to consent to apps Microsoft flags as risky.'

    $defaults = $policy.DefaultUserRolePermissions
    $consent = @($defaults.PermissionGrantPoliciesAssigned | Where-Object { $_ -like 'ManagePermissionGrantsForSelf.*' })
    $consentLabel = if ($consent.Count) { ($consent -replace '^ManagePermissionGrantsForSelf\.', '') -join ', ' } else { 'disabled' }
    $consentStatus = if ($consent -match 'legacy') { 'CRITICAL' } else { 'OK' }
    Add-Row $area 'User consent to apps' $consentLabel $consentStatus `
        'Allow user consent only for verified publishers and low-risk permissions, and turn on the admin consent workflow.'
    Add-Row $area 'Users can register applications' $defaults.AllowedToCreateApps $(if ($defaults.AllowedToCreateApps) { 'WARN' } else { 'OK' }) `
        'Turn off and give the Application Developer role to the people who need it.'
    Add-Row $area 'Users can create tenants' $defaults.AllowedToCreateTenants $(if ($defaults.AllowedToCreateTenants) { 'WARN' } else { 'OK' }) `
        'Turn off so new tenants are created by admins only.'
} catch {
    Add-Row 'Entra ID' 'Authorization policy' $_.Exception.Message 'UNKNOWN' 'Check that you have Policy.Read.All and a reader role.'
}

# Cross-tenant access defaults
try {
    $cross = Get-MgPolicyCrossTenantAccessPolicyDefault
    $area = 'Cross-tenant access'
    $b2bIn = if ($cross.B2BCollaborationInbound -and $cross.B2BCollaborationInbound.UsersAndGroups) { $cross.B2BCollaborationInbound.UsersAndGroups.AccessType } else { 'not set' }
    Add-Row $area 'B2B collaboration inbound (default)' $b2bIn 'OK' ''
    $directIn = if ($cross.B2BDirectConnectInbound -and $cross.B2BDirectConnectInbound.UsersAndGroups) { $cross.B2BDirectConnectInbound.UsersAndGroups.AccessType } else { 'not set' }
    Add-Row $area 'B2B direct connect inbound (default)' $directIn $(if ("$directIn" -eq 'allowed') { 'WARN' } else { 'OK' }) `
        'Block direct connect by default and allow it only for named partner tenants (Teams shared channels).'
    $mfaTrust = if ($cross.InboundTrust) { [bool]$cross.InboundTrust.IsMfaAccepted } else { $false }
    Add-Row $area 'Trust MFA from other tenants (default)' $mfaTrust 'OK' ''
} catch {
    Add-Row 'Cross-tenant access' 'Default policy' $_.Exception.Message 'UNKNOWN' 'Check that you have Policy.Read.All.'
}

# SharePoint and OneDrive
try {
    $sharepoint = Get-MgAdminSharepointSetting
    $area = 'SharePoint and OneDrive'
    $capability = "$($sharepoint.SharingCapability)"
    $labels = @{
        externalUserAndGuestSharing     = 'Anyone links allowed'
        externalUserSharingOnly         = 'New and existing guests'
        existingExternalUserSharingOnly = 'Existing guests only'
        disabled                        = 'Only people in the organisation'
    }
    $label = if ($labels.ContainsKey($capability)) { $labels[$capability] } else { $capability }
    Add-Row $area 'Tenant sharing level' $label $(if ($capability -eq 'externalUserAndGuestSharing') { 'WARN' } else { 'OK' }) `
        'Allow Anyone links only on sites that need them; set an expiry for Anyone links if you keep them.'
    $mode = "$($sharepoint.SharingDomainRestrictionMode)"
    Add-Row $area 'Sharing domain restriction' $mode $(if ($mode -eq 'none' -and $capability -ne 'disabled') { 'WARN' } else { 'OK' }) `
        'Consider an allow list (or at least a block list) of domains for external sharing.'
    Add-Row $area 'Guests can reshare' $sharepoint.IsResharingByExternalUsersEnabled $(if ($sharepoint.IsResharingByExternalUsersEnabled) { 'WARN' } else { 'OK' }) `
        'Turn off so guests cannot share items they do not own.'
} catch {
    Add-Row 'SharePoint and OneDrive' 'Tenant settings' $_.Exception.Message 'UNKNOWN' 'Needs SharePointTenantSettings.Read.All and Global Reader or SharePoint Administrator.'
}

Write-Host ("{0} setting(s) checked: {1} CRITICAL, {2} WARN, {3} UNKNOWN." -f $rows.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count,
    @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object Status -eq 'UNKNOWN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>External collaboration settings</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>External collaboration settings</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
