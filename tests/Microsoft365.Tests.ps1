# Behaviour tests for the Microsoft 365 scripts in entra-id, exchange-online, teams,
# sharepoint-onedrive, intune and tenant. Every Graph and Exchange cmdlet is a stub: no tenant is contacted.
BeforeAll {
    $script:m365 = Join-Path $PSScriptRoot '..' 'scripts' 'microsoft-365'

    # Stubs with no parameters accept any arguments; each test replaces them with a Mock.
    $plain = 'Connect-MgGraph', 'Connect-ExchangeOnline', 'Get-MgContext', 'Get-ConnectionInformation',
        'Get-MgUser', 'Get-MgReportAuthenticationMethodUserRegistrationDetail', 'Get-MgAuditLogSignIn', 'Get-MgRiskyUser',
        'Get-MgRiskDetection', 'Get-MgIdentityConditionalAccessPolicy', 'Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy',
        'Get-MgUserTransitiveMemberOf', 'Get-MgServicePrincipalAppRoleAssignedTo', 'Get-MgOauth2PermissionGrant',
        'Get-MgRoleManagementDirectoryRoleDefinition', 'Get-MgRoleManagementDirectoryRoleAssignmentSchedule',
        'Get-MgRoleManagementDirectoryRoleEligibilitySchedule', 'Get-MgPolicyAuthorizationPolicy', 'Get-MgPolicyCrossTenantAccessPolicyDefault',
        'Get-MgAdminSharepointSetting', 'Get-MgSubscribedSku', 'Get-MgGroup', 'Get-MgOrganization', 'Get-MgAuditLogDirectoryAudit',
        'Get-EXOMailbox', 'Get-AcceptedDomain', 'Get-HostedOutboundSpamFilterPolicy', 'Get-RemoteDomain', 'Get-TransportRule',
        'Get-EXORecipientPermission', 'Get-User', 'Get-EXOMailboxFolderStatistics',
        'Get-MessageTraceV2', 'Get-MessageTraceDetailV2', 'Get-DistributionGroup', 'Get-DkimSigningConfig',
        'Get-MgDeviceManagementManagedDevice', 'Get-MgSecuritySecureScore', 'Get-MgSecuritySecureScoreControlProfile',
        'Get-MgServiceAnnouncementIssue', 'Get-MgServiceAnnouncementMessage', 'Get-MgServiceAnnouncementHealthOverview',
        'Get-AdminAuditLogConfig', 'Search-UnifiedAuditLog', 'Get-MgSite', 'Get-MgSiteDrive', 'Get-MgUserDrive', 'Get-MgDriveRoot'
    foreach ($name in $plain) { Set-Item -Path "function:global:$name" -Value { } }

    # Stubs that tests filter on, so they declare the parameters.
    function global:Get-MgServicePrincipal { param($Filter, $ServicePrincipalId, $Property, [switch]$All) $null = $Filter, $ServicePrincipalId, $Property, $All }
    function global:Get-MgDirectoryObject { param($DirectoryObjectId) $null = $DirectoryObjectId }
    function global:Get-MgGroupOwnerAsUser { param($GroupId, $Property, [switch]$All) $null = $GroupId, $Property, $All }
    function global:Get-MgGroupMemberAsUser { param($GroupId, $Property, [switch]$All) $null = $GroupId, $Property, $All }
    function global:Get-MgDriveItemChild { param($DriveId, $DriveItemId, [switch]$All) $null = $DriveId, $DriveItemId, $All }
    function global:Get-MgDriveItemPermission { param($DriveId, $DriveItemId, [switch]$All) $null = $DriveId, $DriveItemId, $All }
    function global:Get-MgReportMailboxUsageDetail { param($Period, $OutFile) $null = $Period, $OutFile }
    function global:Get-MgReportTeamActivityDetail { param($Period, $OutFile) $null = $Period, $OutFile }
    function global:Get-MgReportSharePointSiteUsageDetail { param($Period, $OutFile) $null = $Period, $OutFile }
    function global:Get-MgReportOneDriveUsageAccountDetail { param($Period, $OutFile) $null = $Period, $OutFile }
    Set-Item -Path 'function:global:Get-EXOMailboxStatistics' -Value { param($UserPrincipalName, [switch]$Archive, $Properties) $null = $UserPrincipalName, $Archive, $Properties }
    function global:Get-EXOMailboxPermission { param($UserPrincipalName) $null = $UserPrincipalName }
    function global:Get-EXOMailboxFolderPermission { param($Identity) $null = $Identity }
    function global:Get-InboxRule { param($Mailbox, [switch]$IncludeHidden) $null = $Mailbox, $IncludeHidden }
    function global:Get-DistributionGroupMember { param($Identity, $ResultSize) $null = $Identity, $ResultSize }
    function global:Resolve-DnsName { [CmdletBinding()] param($Name, $Type, [switch]$DnsOnly) $null = $Name, $Type, $DnsOnly }

    Mock Import-Module { }
    Mock Write-Host { }
    Mock Get-MgContext { [pscustomobject]@{ AuthType = 'AppOnly'; Scopes = @(); TenantId = 'home-tenant' } }
    Mock Get-ConnectionInformation { [pscustomobject]@{ State = 'Connected' } }

    # A Conditional Access policy with every property the scripts read.
    function global:Get-TestPolicy {
        param([string]$Name, [string]$State = 'enabled', [string[]]$IncludeUsers = @('All'), [string[]]$ExcludeGroups = @(), [string[]]$IncludeGroups = @(),
            [string[]]$IncludeApps = @('All'), [string[]]$Grant = @('mfa'), [string[]]$ClientAppTypes = @('all'), [string[]]$Locations = @())
        [pscustomobject]@{
            DisplayName   = $Name
            State         = $State
            Conditions    = [pscustomobject]@{
                Users               = [pscustomobject]@{ IncludeUsers = $IncludeUsers; ExcludeUsers = @(); IncludeGroups = $IncludeGroups; ExcludeGroups = $ExcludeGroups
                    IncludeRoles = @(); ExcludeRoles = @(); IncludeGuestsOrExternalUsers = $null; ExcludeGuestsOrExternalUsers = $null }
                Applications        = [pscustomobject]@{ IncludeApplications = $IncludeApps; ExcludeApplications = @(); IncludeUserActions = @(); IncludeAuthenticationContextClassReferences = @() }
                ClientAppTypes      = $ClientAppTypes
                Platforms           = $null
                Locations           = $(if ($Locations) { [pscustomobject]@{ IncludeLocations = $Locations; ExcludeLocations = @() } } else { $null })
                SignInRiskLevels    = @()
                UserRiskLevels      = @()
                Devices             = $null
                AuthenticationFlows = $null
            }
            GrantControls = [pscustomobject]@{ BuiltInControls = $Grant; AuthenticationStrength = $null; Operator = 'OR' }
        }
    }
}

Describe 'Entra ID: Get-InactiveUserReport' {
    It 'flags inactive and never-used accounts, skips recent users and guests' {
        Mock Get-MgUser {
            $base = @{ Id = '1'; DisplayName = 'u'; AccountEnabled = $true; AssignedLicenses = @(1) }
            [pscustomobject]($base + @{ UserPrincipalName = 'active@example.test'; UserType = 'Member'; CreatedDateTime = (Get-Date).AddDays(-500)
                    SignInActivity = [pscustomobject]@{ LastSignInDateTime = Get-Date; LastNonInteractiveSignInDateTime = $null; LastSuccessfulSignInDateTime = $null } })
            [pscustomobject]($base + @{ UserPrincipalName = 'idle@example.test'; UserType = 'Member'; CreatedDateTime = (Get-Date).AddDays(-500)
                    SignInActivity = [pscustomobject]@{ LastSignInDateTime = (Get-Date).AddDays(-120); LastNonInteractiveSignInDateTime = (Get-Date).AddDays(-100); LastSuccessfulSignInDateTime = $null } })
            [pscustomobject]($base + @{ UserPrincipalName = 'never@example.test'; UserType = 'Member'; CreatedDateTime = (Get-Date).AddDays(-200); SignInActivity = $null })
            [pscustomobject]($base + @{ UserPrincipalName = 'guest@example.test'; UserType = 'Guest'; CreatedDateTime = (Get-Date).AddDays(-900); SignInActivity = $null })
        }
        $result = @(& "$m365/entra-id/Get-InactiveUserReport.ps1")
        $result.UserPrincipalName | Should -Be @('never@example.test', 'idle@example.test')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        ($result | Where-Object UserPrincipalName -eq 'idle@example.test').DaysInactive | Should -Be 100
    }
}

Describe 'Entra ID: Get-WeakAuthMethodReport' {
    It 'rates admins and users by their strongest method' {
        Mock Get-MgReportAuthenticationMethodUserRegistrationDetail {
            [pscustomobject]@{ UserPrincipalName = 'admin-sms'; UserDisplayName = 'a'; UserType = 'member'; IsAdmin = $true; MethodsRegistered = @('mobilePhone') }
            [pscustomobject]@{ UserPrincipalName = 'user-sms'; UserDisplayName = 'b'; UserType = 'member'; IsAdmin = $false; MethodsRegistered = @('mobilePhone', 'email') }
            [pscustomobject]@{ UserPrincipalName = 'user-key'; UserDisplayName = 'c'; UserType = 'member'; IsAdmin = $false; MethodsRegistered = @('fido2') }
            [pscustomobject]@{ UserPrincipalName = 'admin-app'; UserDisplayName = 'd'; UserType = 'member'; IsAdmin = $true; MethodsRegistered = @('microsoftAuthenticatorPush') }
            [pscustomobject]@{ UserPrincipalName = 'nobody'; UserDisplayName = 'e'; UserType = 'member'; IsAdmin = $false; MethodsRegistered = @() }
        }
        $result = @(& "$m365/entra-id/Get-WeakAuthMethodReport.ps1")
        ($result | Where-Object UserPrincipalName -eq 'admin-sms').Status | Should -Be 'CRITICAL'
        ($result | Where-Object UserPrincipalName -eq 'nobody').Status | Should -Be 'CRITICAL'
        ($result | Where-Object UserPrincipalName -eq 'user-sms').Status | Should -Be 'WARN'
        ($result | Where-Object UserPrincipalName -eq 'admin-app').Finding | Should -Be 'Admin without a phishing-resistant method'
        $result.UserPrincipalName | Should -Not -Contain 'user-key'
    }
}

Describe 'Entra ID: Get-SignInFailureReport' {
    It 'explains codes offline without connecting' {
        Mock Connect-MgGraph { throw 'should not connect' }
        $result = @(& "$m365/entra-id/Get-SignInFailureReport.ps1" -ErrorCode 'AADSTS53003', '50074', '999999')
        $result.Kind | Should -Be @('Policy', 'Interrupt', 'Other')
        $result.Status | Should -Be @('WARN', 'OK', 'WARN')
        Should -Invoke Connect-MgGraph -Times 0
    }
    It 'marks bad passwords across many users as CRITICAL' {
        Mock Get-MgAuditLogSignIn {
            foreach ($i in 1..12) {
                [pscustomobject]@{ Status = [pscustomobject]@{ ErrorCode = 50126; FailureReason = 'Invalid' }; UserPrincipalName = "u$i@example.test"
                    AppDisplayName = 'Office'; IPAddress = '192.0.2.10'; CreatedDateTime = Get-Date }
            }
            [pscustomobject]@{ Status = [pscustomobject]@{ ErrorCode = 50140; FailureReason = 'KMSI' }; UserPrincipalName = 'x@example.test'
                AppDisplayName = 'Office'; IPAddress = '192.0.2.11'; CreatedDateTime = Get-Date }
        }
        $result = @(& "$m365/entra-id/Get-SignInFailureReport.ps1" -Hours 1)
        $result[0].ErrorCode | Should -Be 50126
        $result[0].Status | Should -Be 'CRITICAL'
        $result[0].Users | Should -Be 12
        $result[0].TopIPs | Should -Be '192.0.2.10 (12)'
        ($result | Where-Object ErrorCode -eq 50140).Status | Should -Be 'OK'
    }
}

Describe 'Entra ID: Get-RiskyUserSummary' {
    It 'joins detections and rates high risk as CRITICAL' {
        Mock Get-MgRiskyUser {
            [pscustomobject]@{ Id = 'a'; UserPrincipalName = 'a@example.test'; UserDisplayName = 'A'; RiskLevel = 'high'; RiskState = 'atRisk'; RiskDetail = 'none'; RiskLastUpdatedDateTime = Get-Date }
            [pscustomobject]@{ Id = 'b'; UserPrincipalName = 'b@example.test'; UserDisplayName = 'B'; RiskLevel = 'medium'; RiskState = 'atRisk'; RiskDetail = 'none'; RiskLastUpdatedDateTime = Get-Date }
        }
        Mock Get-MgRiskDetection {
            [pscustomobject]@{ UserId = 'a'; DetectedDateTime = Get-Date; RiskEventType = 'leakedCredentials'; IPAddress = $null }
            [pscustomobject]@{ UserId = 'a'; DetectedDateTime = Get-Date; RiskEventType = 'anonymizedIPAddress'; IPAddress = '198.51.100.7' }
        }
        $result = @(& "$m365/entra-id/Get-RiskyUserSummary.ps1")
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[0].Detections | Should -Be 2
        $result[0].RecentIPs | Should -Be '198.51.100.7'
        $result[1].Detections | Should -Be 0
    }
}

Describe 'Entra ID: Get-ConditionalAccessGapReport' {
    It 'is CRITICAL when nothing is enabled and security defaults are off' {
        Mock Get-MgIdentityConditionalAccessPolicy { }
        Mock Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy { [pscustomobject]@{ IsEnabled = $false } }
        $result = @(& "$m365/entra-id/Get-ConditionalAccessGapReport.ps1")
        ($result | Where-Object Check -eq 'Any protection enabled').Status | Should -Be 'CRITICAL'
        ($result | Where-Object Check -eq 'MFA required for all users and all apps').Status | Should -Be 'CRITICAL'
    }
    It 'accepts an enforced MFA policy and names a report-only one' {
        Mock Get-MgIdentityConditionalAccessPolicy {
            Get-TestPolicy -Name 'MFA all' -ExcludeGroups 'breakglass'
            Get-TestPolicy -Name 'Block legacy' -State 'enabledForReportingButNotEnforced' -Grant 'block' -ClientAppTypes 'exchangeActiveSync', 'other'
        }
        $result = @(& "$m365/entra-id/Get-ConditionalAccessGapReport.ps1")
        ($result | Where-Object Check -eq 'MFA required for all users and all apps').Status | Should -Be 'OK'
        ($result | Where-Object Check -eq 'MFA required for Global Administrators').Status | Should -Be 'OK'
        $legacy = $result | Where-Object Check -eq 'Legacy authentication blocked'
        $legacy.Status | Should -Be 'CRITICAL'
        $legacy.Detail | Should -BeLike '*report-only: Block legacy*'
        ($result | Where-Object Check -eq 'Emergency access and exclusions').Status | Should -Be 'OK'
    }
}

Describe 'Entra ID: Test-ConditionalAccessCoverage' {
    It 'matches group targeting, exclusions and conditions it cannot evaluate' {
        Mock Get-MgUser { [pscustomobject]@{ Id = 'u1'; UserPrincipalName = 'u1@example.test'; UserType = 'Member' } }
        Mock Get-MgUserTransitiveMemberOf { [pscustomobject]@{ Id = 'g1'; AdditionalProperties = @{ '@odata.type' = '#microsoft.graph.group' } } }
        Mock Get-MgIdentityConditionalAccessPolicy {
            Get-TestPolicy -Name 'Block sales' -IncludeUsers @() -IncludeGroups 'g1' -Grant 'block'
            Get-TestPolicy -Name 'MFA except g1' -ExcludeGroups 'g1'
            Get-TestPolicy -Name 'MFA outside office' -Locations 'All'
            Get-TestPolicy -Name 'Old' -State 'disabled'
        }
        $result = @(& "$m365/entra-id/Test-ConditionalAccessCoverage.ps1" -UserPrincipalName 'u1@example.test')
        $result.Count | Should -Be 3
        ($result | Where-Object Policy -eq 'Block sales').Status | Should -Be 'CRITICAL'
        ($result | Where-Object Policy -eq 'MFA except g1').Why | Should -Be 'user excluded'
        ($result | Where-Object Policy -eq 'MFA outside office').Applies | Should -Be 'Depends'
    }
}

Describe 'Entra ID: Get-OAuthAppPermissionRisk' {
    It 'rates an unverified third-party app with app-only mail access as CRITICAL' {
        Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = 'graph'; AppRoles = @([pscustomobject]@{ Id = 'r1'; Value = 'Mail.Read' }) } } -ParameterFilter { $Filter -like '*00000003-0000-0000-c000-000000000000*' }
        Mock Get-MgServicePrincipal { } -ParameterFilter { $Filter -and $Filter -notlike '*00000003-0000-0000-c000-000000000000*' }
        Mock Get-MgServicePrincipal { [pscustomobject]@{ Id = $ServicePrincipalId; DisplayName = "app-$ServicePrincipalId"; AppId = 'x'; AppOwnerOrganizationId = 'other-tenant'; VerifiedPublisher = $null } } -ParameterFilter { $ServicePrincipalId }
        Mock Get-MgServicePrincipalAppRoleAssignedTo { [pscustomobject]@{ PrincipalType = 'ServicePrincipal'; PrincipalId = 'c1'; AppRoleId = 'r1' } }
        Mock Get-MgOauth2PermissionGrant {
            [pscustomobject]@{ ClientId = 'c2'; ConsentType = 'Principal'; Scope = 'User.Read Files.Read.All' }
            [pscustomobject]@{ ClientId = 'c3'; ConsentType = 'AllPrincipals'; Scope = 'User.Read openid' }
        }
        $result = @(& "$m365/entra-id/Get-OAuthAppPermissionRisk.ps1")
        $result.App | Should -Be @('app-c1', 'app-c2')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[1].HighRisk | Should -Be 'Files.Read.All'
        @(& "$m365/entra-id/Get-OAuthAppPermissionRisk.ps1" -IncludeAll).Count | Should -Be 3
    }
}

Describe 'Entra ID: Get-PrivilegedRoleSchedule' {
    BeforeAll {
        Mock Get-MgRoleManagementDirectoryRoleDefinition {
            [pscustomobject]@{ Id = '62e90394-69f5-4237-9190-012177145e10'; DisplayName = 'Global Administrator' }
            [pscustomobject]@{ Id = '194ae4cb-b126-40b2-bd5b-6091b380977d'; DisplayName = 'Security Administrator' }
        }
        Mock Get-MgDirectoryObject {
            [pscustomobject]@{ Id = $DirectoryObjectId; AdditionalProperties = @{ '@odata.type' = '#microsoft.graph.user'; userPrincipalName = "$DirectoryObjectId@example.test"; userType = $(if ($DirectoryObjectId -eq 'guest') { 'Guest' } else { 'Member' }) } }
        }
    }
    It 'flags too many permanent Global Administrators and guest admins' {
        $permanent = [pscustomobject]@{ Expiration = [pscustomobject]@{ Type = 'noExpiration'; EndDateTime = $null } }
        Mock Get-MgRoleManagementDirectoryRoleAssignmentSchedule {
            foreach ($id in 'ga1', 'ga2', 'ga3') {
                [pscustomobject]@{ RoleDefinitionId = '62e90394-69f5-4237-9190-012177145e10'; PrincipalId = $id; AssignmentType = 'Assigned'; MemberType = 'Direct'; DirectoryScopeId = '/'; ScheduleInfo = $permanent }
            }
            [pscustomobject]@{ RoleDefinitionId = '194ae4cb-b126-40b2-bd5b-6091b380977d'; PrincipalId = 'guest'; AssignmentType = 'Assigned'; MemberType = 'Direct'; DirectoryScopeId = '/'; ScheduleInfo = $permanent }
        }
        Mock Get-MgRoleManagementDirectoryRoleEligibilitySchedule {
            [pscustomobject]@{ RoleDefinitionId = '194ae4cb-b126-40b2-bd5b-6091b380977d'; PrincipalId = 'eligible'; MemberType = 'Direct'; DirectoryScopeId = '/'
                ScheduleInfo = [pscustomobject]@{ Expiration = [pscustomobject]@{ Type = 'afterDateTime'; EndDateTime = (Get-Date).AddDays(200) } } }
        }
        $result = @(& "$m365/entra-id/Get-PrivilegedRoleSchedule.ps1")
        @($result | Where-Object Status -eq 'CRITICAL').Count | Should -Be 4
        ($result | Where-Object Principal -eq 'eligible@example.test').Status | Should -Be 'OK'
        ($result | Where-Object Principal -eq 'guest@example.test').Hint | Should -BeLike 'A guest*'
    }
    It 'stops with a warning when PIM is not available' {
        Mock Get-MgRoleManagementDirectoryRoleAssignmentSchedule { throw 'AadPremiumLicenseRequired' }
        $output = & "$m365/entra-id/Get-PrivilegedRoleSchedule.ps1" 3>&1
        "$output" | Should -BeLike '*PIM needs Entra ID P2*'
    }
}

Describe 'Entra ID: Get-ExternalCollaborationSettings' {
    It 'rates wide settings and reports unreadable sections as UNKNOWN' {
        Mock Get-MgPolicyAuthorizationPolicy {
            [pscustomobject]@{ AllowInvitesFrom = 'everyone'; GuestUserRoleId = 'a0b1b346-4d3e-4e8b-98f8-753987be4970'; AllowedToSignUpEmailBasedSubscriptions = $false
                AllowEmailVerifiedUsersToJoinOrganization = $false; AllowUserConsentForRiskyApps = $false
                DefaultUserRolePermissions = [pscustomobject]@{ PermissionGrantPoliciesAssigned = @('ManagePermissionGrantsForSelf.microsoft-user-default-legacy'); AllowedToCreateApps = $true; AllowedToCreateTenants = $false } }
        }
        Mock Get-MgPolicyCrossTenantAccessPolicyDefault { throw 'Forbidden' }
        Mock Get-MgAdminSharepointSetting { [pscustomobject]@{ SharingCapability = 'externalUserAndGuestSharing'; SharingDomainRestrictionMode = 'none'; IsResharingByExternalUsersEnabled = $false } }
        $result = @(& "$m365/entra-id/Get-ExternalCollaborationSettings.ps1")
        ($result | Where-Object Setting -eq 'Guest directory access').Status | Should -Be 'CRITICAL'
        ($result | Where-Object Setting -eq 'User consent to apps').Status | Should -Be 'CRITICAL'
        ($result | Where-Object Setting -eq 'Who can invite guests').Status | Should -Be 'WARN'
        ($result | Where-Object Area -eq 'Cross-tenant access').Status | Should -Be 'UNKNOWN'
        ($result | Where-Object Setting -eq 'Tenant sharing level').Value | Should -Be 'Anyone links allowed'
    }
}

Describe 'Entra ID: Get-LicenseAssignmentError' {
    It 'explains group licensing errors and missing usage locations' {
        Mock Get-MgSubscribedSku { [pscustomobject]@{ SkuId = 'sku1'; SkuPartNumber = 'SPE_E3' } }
        Mock Get-MgGroup { [pscustomobject]@{ Id = 'grp1'; DisplayName = 'Licence E3' } }
        Mock Get-MgUser {
            [pscustomobject]@{ Id = '1'; UserPrincipalName = 'a@example.test'; DisplayName = 'A'; UsageLocation = 'GB'; AssignedLicenses = @()
                LicenseAssignmentStates = @([pscustomobject]@{ State = 'Error'; Error = 'CountViolation'; SkuId = 'sku1'; AssignedByGroup = 'grp1' }) }
            [pscustomobject]@{ Id = '2'; UserPrincipalName = 'b@example.test'; DisplayName = 'B'; UsageLocation = $null; AssignedLicenses = @(1); LicenseAssignmentStates = @() }
        }
        $result = @(& "$m365/entra-id/Get-LicenseAssignmentError.ps1")
        $result[0].Status | Should -Be 'CRITICAL'
        $result[0].Sku | Should -Be 'SPE_E3'
        $result[0].AssignedBy | Should -Be 'Group: Licence E3'
        $result[1].Error | Should -Be 'NoUsageLocation'
    }
}

Describe 'Entra ID: Get-LicenseWasteReport' {
    It 'finds disabled licensed accounts and overlapping SKUs' {
        Mock Get-MgSubscribedSku {
            [pscustomobject]@{ SkuId = 's1'; SkuPartNumber = 'ENTERPRISEPACK' }
            [pscustomobject]@{ SkuId = 's2'; SkuPartNumber = 'SPE_E3' }
        }
        Mock Get-MgUser {
            $recent = [pscustomobject]@{ LastSignInDateTime = Get-Date; LastNonInteractiveSignInDateTime = $null; LastSuccessfulSignInDateTime = $null }
            [pscustomobject]@{ Id = '1'; UserPrincipalName = 'left@example.test'; DisplayName = 'L'; UserType = 'Member'; AccountEnabled = $false; CreatedDateTime = (Get-Date).AddDays(-900)
                AssignedLicenses = @([pscustomobject]@{ SkuId = 's2' }); LicenseAssignmentStates = @(); SignInActivity = $recent }
            [pscustomobject]@{ Id = '2'; UserPrincipalName = 'both@example.test'; DisplayName = 'B'; UserType = 'Member'; AccountEnabled = $true; CreatedDateTime = (Get-Date).AddDays(-900)
                AssignedLicenses = @([pscustomobject]@{ SkuId = 's1' }, [pscustomobject]@{ SkuId = 's2' }); LicenseAssignmentStates = @(); SignInActivity = $recent }
            [pscustomobject]@{ Id = '3'; UserPrincipalName = 'none@example.test'; DisplayName = 'N'; UserType = 'Member'; AccountEnabled = $true; CreatedDateTime = Get-Date
                AssignedLicenses = @(); LicenseAssignmentStates = @(); SignInActivity = $null }
        }
        $result = @(& "$m365/entra-id/Get-LicenseWasteReport.ps1")
        $result.Reason | Should -Be @('Disabled account', 'Overlap')
        ($result | Where-Object Reason -eq 'Overlap').Detail | Should -Be 'ENTERPRISEPACK already included in SPE_E3'
    }
}

Describe 'Entra ID: Get-HybridSyncStatus' {
    It 'flags a stale sync and per-object errors' {
        Mock Get-MgOrganization { [pscustomobject]@{ Id = 'o'; DisplayName = 'Org'; OnPremisesSyncEnabled = $true; OnPremisesLastSyncDateTime = (Get-Date).ToUniversalTime().AddHours(-30) } }
        Mock Get-MgUser {
            [pscustomobject]@{ Id = '1'; UserPrincipalName = 'dup@example.test'; OnPremisesSyncEnabled = $true
                OnPremisesProvisioningErrors = @([pscustomobject]@{ Category = 'PropertyConflict'; PropertyCausingError = 'ProxyAddresses'; Value = 'smtp:dup@example.test'; OccurredDateTime = Get-Date }) }
        }
        Mock Get-MgGroup { }
        $result = @(& "$m365/entra-id/Get-HybridSyncStatus.ps1")
        $result[0].Status | Should -Be 'CRITICAL'
        $result[1].Finding | Should -Be 'PropertyConflict on ProxyAddresses'
    }
}

Describe 'Entra ID: Get-DirectoryAuditHighRiskChange' {
    It 'keeps only watched activities and rates them' {
        Mock Get-MgAuditLogDirectoryAudit {
            $who = [pscustomobject]@{ User = [pscustomobject]@{ UserPrincipalName = 'admin@example.test' }; App = $null }
            $target = @([pscustomobject]@{ UserPrincipalName = $null; DisplayName = 'example.test'; Id = 't' })
            [pscustomobject]@{ ActivityDisplayName = 'Set domain authentication'; ActivityDateTime = Get-Date; InitiatedBy = $who; TargetResources = $target; Result = 'success' }
            [pscustomobject]@{ ActivityDisplayName = 'Update user'; ActivityDateTime = Get-Date; InitiatedBy = $who; TargetResources = $target; Result = 'success' }
            [pscustomobject]@{ ActivityDisplayName = 'Add owner to application'; ActivityDateTime = (Get-Date).AddHours(-1); InitiatedBy = $who; TargetResources = $target; Result = 'success' }
        }
        $result = @(& "$m365/entra-id/Get-DirectoryAuditHighRiskChange.ps1")
        $result.Activity | Should -Be @('Set domain authentication', 'Add owner to application')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[0].InitiatedBy | Should -Be 'admin@example.test'
    }
}

Describe 'Exchange Online: Get-MailboxQuotaPressure' {
    It 'reads byte counts from size text and reports unreadable mailboxes as UNKNOWN' {
        Mock Get-EXOMailbox {
            [pscustomobject]@{ UserPrincipalName = 'full@example.test'; RecipientTypeDetails = 'UserMailbox'; ProhibitSendQuota = '50 GB (53,687,091,200 bytes)'; ProhibitSendReceiveQuota = 'Unlimited'; ArchiveStatus = 'None'; ArchiveQuota = 'Unlimited' }
            [pscustomobject]@{ UserPrincipalName = 'fine@example.test'; RecipientTypeDetails = 'UserMailbox'; ProhibitSendQuota = '50 GB (53,687,091,200 bytes)'; ProhibitSendReceiveQuota = 'Unlimited'; ArchiveStatus = 'None'; ArchiveQuota = 'Unlimited' }
            [pscustomobject]@{ UserPrincipalName = 'broken@example.test'; RecipientTypeDetails = 'UserMailbox'; ProhibitSendQuota = '50 GB (53,687,091,200 bytes)'; ProhibitSendReceiveQuota = 'Unlimited'; ArchiveStatus = 'None'; ArchiveQuota = 'Unlimited' }
        }
        Mock Get-EXOMailboxStatistics { [pscustomobject]@{ TotalItemSize = '48 GB (51,539,607,552 bytes)' } } -ParameterFilter { $UserPrincipalName -eq 'full@example.test' }
        Mock Get-EXOMailboxStatistics { [pscustomobject]@{ TotalItemSize = '1 GB (1,073,741,824 bytes)' } } -ParameterFilter { $UserPrincipalName -eq 'fine@example.test' }
        Mock Get-EXOMailboxStatistics { throw 'not found' } -ParameterFilter { $UserPrincipalName -eq 'broken@example.test' }
        $result = @(& "$m365/exchange-online/Get-MailboxQuotaPressure.ps1")
        $result.Mailbox | Should -Be @('full@example.test', 'broken@example.test')
        $result.Status | Should -Be @('CRITICAL', 'UNKNOWN')
        $result[0].PercentUsed | Should -Be 96
    }
}

Describe 'Exchange Online: Get-InactiveMailboxReport' {
    It 'reads the usage report and skips active and deleted mailboxes' {
        Mock Get-MgReportMailboxUsageDetail {
            $old = (Get-Date).AddDays(-200).ToString('yyyy-MM-dd'); $new = (Get-Date).AddDays(-2).ToString('yyyy-MM-dd')
            @(
                'User Principal Name,Display Name,Is Deleted,Created Date,Last Activity Date,Item Count,Storage Used (Byte)'
                "old@example.test,Old,False,2020-01-01,$old,10,1073741824"
                "new@example.test,New,False,2020-01-01,$new,10,1"
                "gone@example.test,Gone,True,2020-01-01,$old,10,1"
            ) | Set-Content -LiteralPath $OutFile
        }
        $result = @(& "$m365/exchange-online/Get-InactiveMailboxReport.ps1")
        $result.Mailbox | Should -Be 'old@example.test'
        $result.UsedGB | Should -Be 1
    }
}

Describe 'Exchange Online: Get-SuspiciousInboxRule' {
    It 'scores hide-and-forward rules' {
        Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'example.test' } }
        Mock Get-InboxRule {
            function Get-TestRule([string]$Name, $ForwardTo = $null, [bool]$Delete = $false, $Folder = $null, $Words = $null) {
                [pscustomobject]@{ Name = $Name; Enabled = $true; ForwardTo = $ForwardTo; ForwardAsAttachmentTo = $null; RedirectTo = $null; DeleteMessage = $Delete
                    MoveToFolder = $Folder; MarkAsRead = $false; SubjectContainsWords = $Words; BodyContainsWords = $null; SubjectOrBodyContainsWords = $null; StopProcessingRules = $false }
            }
            Get-TestRule -Name '.' -ForwardTo @('"X" [SMTP:x@attacker.example]') -Delete $true
            Get-TestRule -Name 'Invoices' -Folder 'RSS Feeds' -Words @('invoice')
            Get-TestRule -Name 'Newsletters' -Folder 'Newsletters'
        }
        $result = @(& "$m365/exchange-online/Get-SuspiciousInboxRule.ps1" -Mailbox 'u@example.test')
        $result.Rule | Should -Be @('.', 'Invoices')
        $result.Status | Should -Be @('CRITICAL', 'CRITICAL')
        $result[0].Signs | Should -BeLike 'forwards outside: *attacker.example*'
    }
    It 'returns UNKNOWN when rules cannot be read' {
        Mock Get-AcceptedDomain { }
        Mock Get-InboxRule { throw 'denied' }
        (& "$m365/exchange-online/Get-SuspiciousInboxRule.ps1" -Mailbox 'u@example.test').Status | Should -Be 'UNKNOWN'
    }
}

Describe 'Exchange Online: Get-ExternalForwardingControl' {
    It 'flags forwarding allowed in policy and external copies in rules' {
        Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'example.test' } }
        Mock Get-HostedOutboundSpamFilterPolicy { [pscustomobject]@{ Name = 'Default'; AutoForwardingMode = 'On' } }
        Mock Get-RemoteDomain { [pscustomobject]@{ Name = 'Default'; DomainName = '*'; AutoForwardEnabled = $true } }
        Mock Get-TransportRule {
            [pscustomobject]@{ Name = 'Copy out'; State = 'Enabled'; RedirectMessageTo = $null; BlindCopyTo = @('archive@vendor.example'); CopyTo = $null; AddToRecipients = $null }
            [pscustomobject]@{ Name = 'Off'; State = 'Disabled'; RedirectMessageTo = @('x@vendor.example'); BlindCopyTo = $null; CopyTo = $null; AddToRecipients = $null }
        }
        $result = @(& "$m365/exchange-online/Get-ExternalForwardingControl.ps1")
        $result.Status | Should -Be @('CRITICAL', 'WARN', 'CRITICAL')
        $result.Name | Should -Not -Contain 'Off'
    }
}

Describe 'Exchange Online: Get-MailboxDelegationReport' {
    It 'rates delegation on personal mailboxes and leftover SIDs' {
        Mock Get-EXOMailbox {
            [pscustomobject]@{ UserPrincipalName = 'boss@example.test'; RecipientTypeDetails = 'UserMailbox'; GrantSendOnBehalfTo = @() }
            [pscustomobject]@{ UserPrincipalName = 'team@example.test'; RecipientTypeDetails = 'SharedMailbox'; GrantSendOnBehalfTo = @('Assistant') }
        }
        Mock Get-EXOMailboxPermission {
            [pscustomobject]@{ User = 'NT AUTHORITY\SELF'; AccessRights = @('FullAccess'); IsInherited = $false; Deny = $false }
            if ($UserPrincipalName -eq 'boss@example.test') {
                [pscustomobject]@{ User = 'assistant@example.test'; AccessRights = @('FullAccess'); IsInherited = $false; Deny = $false }
                [pscustomobject]@{ User = 'S-1-5-21-1-2-3-500'; AccessRights = @('FullAccess'); IsInherited = $false; Deny = $false }
            }
        }
        Mock Get-EXORecipientPermission { }
        $result = @(& "$m365/exchange-online/Get-MailboxDelegationReport.ps1")
        $result.Count | Should -Be 3
        @($result | Where-Object Status -eq 'WARN').Count | Should -Be 2
        ($result | Where-Object Right -eq 'SendOnBehalf').Status | Should -Be 'OK'
    }
}

Describe 'Exchange Online: Get-SharedMailboxHygiene' {
    It 'flags enabled sign-in and no delegates' {
        Mock Get-EXOMailbox { [pscustomobject]@{ UserPrincipalName = 'info@example.test'; ArchiveStatus = 'None' } }
        Mock Get-User { [pscustomobject]@{ UserPrincipalName = 'info@example.test'; AccountDisabled = $false } }
        Mock Get-EXOMailboxPermission { }
        Mock Get-EXOMailboxStatistics { [pscustomobject]@{ TotalItemSize = '10 GB (10,737,418,240 bytes)' } }
        $result = & "$m365/exchange-online/Get-SharedMailboxHygiene.ps1"
        $result.Status | Should -Be 'CRITICAL'
        $result.Findings | Should -Be 'sign-in enabled; no one has Full Access'
        $result.UsedGB | Should -Be 10
    }
}

Describe 'Exchange Online: Get-CalendarPermissionReport' {
    It 'finds the localised calendar and rates Default, Anonymous and delegates' {
        Mock Get-EXOMailboxFolderStatistics { [pscustomobject]@{ FolderType = 'Calendar'; Name = 'Kalender' } }
        Mock Get-EXOMailboxFolderPermission {
            [pscustomobject]@{ User = 'Default'; AccessRights = @('Reviewer'); SharingPermissionFlags = $null }
            [pscustomobject]@{ User = 'Anonymous'; AccessRights = @('None'); SharingPermissionFlags = $null }
            [pscustomobject]@{ User = 'Assistant'; AccessRights = @('Editor'); SharingPermissionFlags = 'Delegate, CanViewPrivateItems' }
            [pscustomobject]@{ User = 'Colleague'; AccessRights = @('Reviewer'); SharingPermissionFlags = $null }
        } -ParameterFilter { $Identity -eq 'ceo@example.test:\Kalender' }
        $result = @(& "$m365/exchange-online/Get-CalendarPermissionReport.ps1" -Mailbox 'ceo@example.test')
        $result.User | Should -Be @('Assistant', 'Default', 'Colleague')
        $result.Status | Should -Be @('WARN', 'WARN', 'OK')
    }
}

Describe 'Exchange Online: Get-MessageTraceSummary' {
    It 'splits long ranges into 10-day windows and explains failures' {
        Mock Get-MessageTraceV2 { [pscustomobject]@{ Received = Get-Date; SenderAddress = 's@example.test'; RecipientAddress = 'r@example.test'; Subject = 'Hi'; Status = 'Failed'; MessageTraceId = [guid]::NewGuid() } }
        Mock Get-MessageTraceDetailV2 { [pscustomobject]@{ Date = Get-Date; Event = 'FAIL'; Action = ''; Detail = '550 5.1.1 mailbox not found' } }
        $result = @(& "$m365/exchange-online/Get-MessageTraceSummary.ps1" -RecipientAddress 'r@example.test' -Days 15 -IncludeDetail)
        Should -Invoke Get-MessageTraceV2 -Times 2 -Exactly
        $result[0].Status | Should -Be 'CRITICAL'
        $result[0].Events | Should -BeLike '*FAIL: 550 5.1.1*'
    }
}

Describe 'Exchange Online: Get-DistributionGroupHealth' {
    It 'detects loops, empty groups and missing owners' {
        Mock Get-DistributionGroup {
            [pscustomobject]@{ DisplayName = 'A'; PrimarySmtpAddress = 'a@example.test'; ManagedBy = @('owner'); RequireSenderAuthenticationEnabled = $true; RecipientTypeDetails = 'MailUniversalDistributionGroup' }
            [pscustomobject]@{ DisplayName = 'B'; PrimarySmtpAddress = 'b@example.test'; ManagedBy = @('owner'); RequireSenderAuthenticationEnabled = $true; RecipientTypeDetails = 'MailUniversalDistributionGroup' }
            [pscustomobject]@{ DisplayName = 'C'; PrimarySmtpAddress = 'c@example.test'; ManagedBy = @(); RequireSenderAuthenticationEnabled = $true; RecipientTypeDetails = 'MailUniversalDistributionGroup' }
        }
        Mock Get-DistributionGroupMember {
            switch ($Identity) {
                'a@example.test' { [pscustomobject]@{ PrimarySmtpAddress = 'b@example.test'; RecipientTypeDetails = 'MailUniversalDistributionGroup'; DisplayName = 'B' } }
                'b@example.test' {
                    [pscustomobject]@{ PrimarySmtpAddress = 'a@example.test'; RecipientTypeDetails = 'MailUniversalDistributionGroup'; DisplayName = 'A' }
                    [pscustomobject]@{ PrimarySmtpAddress = 'p@example.test'; RecipientTypeDetails = 'UserMailbox'; DisplayName = 'P' }
                }
            }
        }
        $result = @(& "$m365/exchange-online/Get-DistributionGroupHealth.ps1")
        $result.Group | Should -Be @('A', 'B', 'C')
        $result.Status | Should -Be @('CRITICAL', 'CRITICAL', 'WARN')
        $result[2].Findings | Should -Be 'no owner; no members'
    }
}

Describe 'Exchange Online: Get-EmailAuthByAcceptedDomain' {
    It 'compares DKIM config with DNS and rates SPF and DMARC' {
        Mock Get-AcceptedDomain { [pscustomobject]@{ DomainName = 'example.test' } }
        Mock Get-DkimSigningConfig { [pscustomobject]@{ Enabled = $true; Selector1CNAME = 'selector1-example-test._domainkey.example.onmicrosoft.com'; Selector2CNAME = 'selector2-example-test._domainkey.example.onmicrosoft.com' } }
        Mock Resolve-DnsName {
            switch ("$Name|$Type") {
                'example.test|MX' { [pscustomobject]@{ Type = 'MX'; NameExchange = 'example-test.mail.protection.outlook.com' } }
                'example.test|TXT' { [pscustomobject]@{ Type = 'TXT'; Strings = @('v=spf1 include:other.example -all') } }
                'selector1._domainkey.example.test|CNAME' { [pscustomobject]@{ Type = 'CNAME'; NameHost = 'selector1-example-test._domainkey.example.onmicrosoft.com' } }
            }
        }
        $result = @(& "$m365/exchange-online/Get-EmailAuthByAcceptedDomain.ps1")
        ($result | Where-Object Check -eq 'MX').Status | Should -Be 'OK'
        ($result | Where-Object Check -eq 'SPF').Status | Should -Be 'WARN'
        ($result | Where-Object Check -eq 'DMARC').Status | Should -Be 'CRITICAL'
        ($result | Where-Object Check -eq 'DKIM selector1 CNAME').Status | Should -Be 'OK'
        ($result | Where-Object Check -eq 'DKIM selector2 CNAME').Status | Should -Be 'WARN'
    }
}

Describe 'Teams: Get-TeamsOwnershipReport' {
    It 'flags ownerless, single-owner and public teams with guests' {
        Mock Get-MgReportTeamActivityDetail {
            @('Team Id,Last Activity Date', "t2,$((Get-Date).AddDays(-3).ToString('yyyy-MM-dd'))") | Set-Content -LiteralPath $OutFile
        }
        Mock Get-MgGroup {
            [pscustomobject]@{ Id = 't1'; DisplayName = 'Orphan'; Visibility = 'Private'; CreatedDateTime = (Get-Date).AddDays(-10) }
            [pscustomobject]@{ Id = 't2'; DisplayName = 'Sales'; Visibility = 'Public'; CreatedDateTime = (Get-Date).AddDays(-400) }
        }
        Mock Get-MgGroupOwnerAsUser { if ($GroupId -eq 't2') { [pscustomobject]@{ Id = 'o'; UserPrincipalName = 'o@example.test'; AccountEnabled = $true } } }
        Mock Get-MgGroupMemberAsUser { if ($GroupId -eq 't2') { [pscustomobject]@{ Id = 'g'; UserType = 'Guest' } } }
        $result = @(& "$m365/teams/Get-TeamsOwnershipReport.ps1")
        $result.Team | Should -Be @('Orphan', 'Sales')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[1].Findings | Should -Be 'single owner; public team with 1 guest(s)'
    }
}

Describe 'SharePoint: Get-SharePointStorageReport' {
    It 'rates quota use and inactivity from the usage report' {
        Mock Get-MgReportSharePointSiteUsageDetail {
            $today = (Get-Date).ToString('yyyy-MM-dd')
            @(
                'Site URL,Owner Principal Name,Is Deleted,Last Activity Date,File Count,Storage Used (Byte),Storage Allocated (Byte)'
                "https://example.sharepoint.com/sites/full,o@example.test,False,$today,10,96,100"
                "https://example.sharepoint.com/sites/idle,o@example.test,False,2020-01-01,10,1,100"
                "https://example.sharepoint.com/sites/ok,o@example.test,False,$today,10,1,100"
            ) | Set-Content -LiteralPath $OutFile
        }
        $result = @(& "$m365/sharepoint-onedrive/Get-SharePointStorageReport.ps1" -Top 0)
        $result.Url | Should -Be @('https://example.sharepoint.com/sites/full', 'https://example.sharepoint.com/sites/idle')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
    }
}

Describe 'SharePoint: Get-SharingLinkReport' {
    It 'reports anonymous edit links as CRITICAL and walks folders' {
        Mock Get-MgUserDrive { [pscustomobject]@{ Id = 'd1'; Name = 'Documents' } }
        Mock Get-MgDriveRoot { [pscustomobject]@{ Id = 'root' } }
        Mock Get-MgDriveItemChild {
            switch ($DriveItemId) {
                'root' {
                    [pscustomobject]@{ Id = 'f1'; Name = 'Budget.xlsx'; Folder = $null; Shared = [pscustomobject]@{ Scope = 'anonymous' }; WebUrl = 'https://example.test/1' }
                    [pscustomobject]@{ Id = 'dir'; Name = 'Projects'; Folder = [pscustomobject]@{ ChildCount = 1 }; Shared = $null; WebUrl = 'https://example.test/2' }
                }
                'dir' { [pscustomobject]@{ Id = 'f2'; Name = 'Plan.docx'; Folder = $null; Shared = [pscustomobject]@{ Scope = 'organization' }; WebUrl = 'https://example.test/3' } }
            }
        }
        Mock Get-MgDriveItemPermission {
            switch ($DriveItemId) {
                'f1' { [pscustomobject]@{ Link = [pscustomobject]@{ Scope = 'anonymous'; Type = 'edit' }; ExpirationDateTime = $null; HasPassword = $false } }
                'f2' { [pscustomobject]@{ Link = [pscustomobject]@{ Scope = 'organization'; Type = 'view' }; ExpirationDateTime = $null; HasPassword = $false } }
            }
        }
        $result = @(& "$m365/sharepoint-onedrive/Get-SharingLinkReport.ps1" -UserPrincipalName 'leaver@example.test')
        $result.Path | Should -Be @('/Budget.xlsx', '/Projects/Plan.docx')
        $result.Status | Should -Be @('CRITICAL', 'OK')
    }
}

Describe 'Intune: Get-IntuneDeviceCompliance' {
    It 'flags jailbroken and stale devices and skips healthy ones' {
        Mock Get-MgDeviceManagementManagedDevice {
            $base = @{ UserPrincipalName = 'u@example.test'; OSVersion = '1'; ManagedDeviceOwnerType = 'company'; IsEncrypted = $true }
            [pscustomobject]($base + @{ DeviceName = 'phone'; OperatingSystem = 'iOS'; ComplianceState = 'compliant'; LastSyncDateTime = Get-Date; JailBroken = 'True' })
            [pscustomobject]($base + @{ DeviceName = 'old-laptop'; OperatingSystem = 'Windows'; ComplianceState = 'compliant'; LastSyncDateTime = (Get-Date).AddDays(-60); JailBroken = 'Unknown' })
            [pscustomobject]($base + @{ DeviceName = 'good'; OperatingSystem = 'Windows'; ComplianceState = 'compliant'; LastSyncDateTime = Get-Date; JailBroken = 'Unknown' })
        }
        $result = @(& "$m365/intune/Get-IntuneDeviceCompliance.ps1")
        $result.Device | Should -Be @('phone', 'old-laptop')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[1].Findings | Should -Be 'no sync for 60 days'
    }
}

Describe 'Tenant: Get-SecureScoreAction' {
    It 'lists open actions by points available and skips done and deprecated ones' {
        Mock Get-MgSecuritySecureScore {
            [pscustomobject]@{ CurrentScore = 40; MaxScore = 100; CreatedDateTime = Get-Date; ControlScores = @(
                    [pscustomobject]@{ ControlName = 'MFA'; Score = 0; ControlCategory = 'Identity' }
                    [pscustomobject]@{ ControlName = 'Audit'; Score = 5; ControlCategory = 'Apps' }
                    [pscustomobject]@{ ControlName = 'Old'; Score = 0; ControlCategory = 'Apps' }
                    [pscustomobject]@{ ControlName = 'Half'; Score = 1; ControlCategory = 'Data' }
                ) }
        }
        Mock Get-MgSecuritySecureScoreControlProfile {
            $base = @{ Service = 'AzureAD'; UserImpact = 'Low'; ImplementationCost = 'Low'; ActionUrl = 'https://example.test' }
            [pscustomobject]($base + @{ Id = 'MFA'; Title = 'Require MFA'; MaxScore = 10; Deprecated = $false; Remediation = '<p>Turn on <b>MFA</b>.</p>' })
            [pscustomobject]($base + @{ Id = 'Audit'; Title = 'Audit'; MaxScore = 5; Deprecated = $false; Remediation = '' })
            [pscustomobject]($base + @{ Id = 'Old'; Title = 'Old'; MaxScore = 9; Deprecated = $true; Remediation = '' })
            [pscustomobject]($base + @{ Id = 'Half'; Title = 'Half'; MaxScore = 3; Deprecated = $false; Remediation = '' })
        }
        $result = @(& "$m365/tenant/Get-SecureScoreAction.ps1")
        $result.Action | Should -Be @('Require MFA', 'Half')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[0].Hint | Should -Be 'Turn on MFA .'
    }
}

Describe 'Tenant: Get-ServiceHealthDigest' {
    It 'rates incidents and near act-by dates as CRITICAL' {
        Mock Get-MgServiceAnnouncementIssue { [pscustomobject]@{ Id = 'EX1'; Service = 'Exchange Online'; Title = 'Delays'; Classification = 'incident'; Status = 'serviceDegradation'; StartDateTime = Get-Date } }
        Mock Get-MgServiceAnnouncementMessage {
            $base = @{ Services = @('Exchange Online'); StartDateTime = Get-Date; IsMajorChange = $false }
            [pscustomobject]($base + @{ Id = 'MC1'; Title = 'Retirement'; Category = 'planForChange'; Severity = 'normal'; ActionRequiredByDateTime = (Get-Date).AddDays(10) })
            [pscustomobject]($base + @{ Id = 'MC2'; Title = 'FYI'; Category = 'stayInformed'; Severity = 'normal'; ActionRequiredByDateTime = $null })
        }
        Mock Get-MgServiceAnnouncementHealthOverview { [pscustomobject]@{ Service = 'Exchange Online'; Status = 'serviceDegradation' } }
        $result = @(& "$m365/tenant/Get-ServiceHealthDigest.ps1")
        $result.Id | Should -Be @('MC1', 'EX1')
        $result.Status | Should -Be @('CRITICAL', 'CRITICAL')
        @(& "$m365/tenant/Get-ServiceHealthDigest.ps1" -Service 'Microsoft Teams').Count | Should -Be 0
    }
}

Describe 'Tenant: Search-M365AuditLog' {
    It 'flattens AuditData and flags bulk activity' {
        Mock Get-AdminAuditLogConfig { [pscustomobject]@{ UnifiedAuditLogIngestionEnabled = $true } }
        Mock Search-UnifiedAuditLog {
            foreach ($i in 1..3) {
                [pscustomobject]@{ Identity = "id$i"; CreationDate = (Get-Date).AddMinutes(-$i); UserIds = 'bulk@example.test'; Operations = 'FileDeleted'
                    AuditData = (@{ Workload = 'OneDrive'; ObjectId = "file$i"; ClientIP = '203.0.113.5'; ResultStatus = 'Succeeded' } | ConvertTo-Json) }
            }
            [pscustomobject]@{ Identity = 'id9'; CreationDate = Get-Date; UserIds = 'one@example.test'; Operations = 'FileRecycled'; AuditData = '{"Workload":"SharePoint"}' }
        }
        $result = @(& "$m365/tenant/Search-M365AuditLog.ps1" -Scenario FileDeletion -BulkThreshold 3)
        $result.Count | Should -Be 4
        @($result | Where-Object Status -eq 'CRITICAL').Count | Should -Be 3
        ($result | Where-Object User -eq 'one@example.test').Workload | Should -Be 'SharePoint'
        ($result | Where-Object Object -eq 'file1').ClientIP | Should -Be '203.0.113.5'
    }
}
