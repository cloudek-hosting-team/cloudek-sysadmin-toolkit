# Behaviour tests with stubbed cmdlets: no directory, tenant or server is contacted.
BeforeAll {
    $script:root = Join-Path $PSScriptRoot '..' 'scripts'
    $stubs = 'Get-ADForest', 'Get-ADDomain', 'Get-ADDomainController', 'Get-ADUser', 'Get-ADOptionalFeature',
        'Get-ADRootDSE', 'Get-ADObject', 'Connect-MgGraph', 'Get-MgApplication', 'Get-MgUser',
        'Get-MgIdentityConditionalAccessPolicy', 'Connect-ExchangeOnline', 'Get-EXOMailbox', 'Get-InboxRule',
        'Get-SmbServerConfiguration', 'New-CimSession', 'Remove-CimSession', 'Get-LocalGroupMember', 'Get-CimInstance'
    foreach ($name in $stubs) {
        # An advanced-free stub accepts any parameters; each test replaces it with a Mock.
        Set-Item -Path "function:global:$name" -Value { }
    }
    # The mocks filter on -Mailbox, so this stub has to declare it.
    function global:Get-InboxRule { param($Mailbox) $null = $Mailbox }
    Mock Import-Module { }
}

Describe 'Get-AdRecoveryReadiness' {
    BeforeAll {
        Mock Get-ADForest { [pscustomobject]@{ ForestMode = 'Windows2016Forest'; SchemaMaster = 'dc1'; DomainNamingMaster = 'dc1' } }
        Mock Get-ADDomain { [pscustomobject]@{ DomainMode = 'Windows2016Domain'; PDCEmulator = 'dc1'; RIDMaster = 'dc1'; InfrastructureMaster = 'dc1' } }
        Mock Get-ADDomainController { [pscustomobject]@{ HostName = 'dc1'; Site = 'A'; IsGlobalCatalog = $true; IsReadOnly = $false; OperatingSystem = 'Server' } }
        Mock Get-ADUser { [pscustomobject]@{ PasswordLastSet = (Get-Date).AddDays(-400) } }
        Mock Get-ADOptionalFeature { [pscustomobject]@{ EnabledScopes = @() } }
        Mock Get-ADRootDSE { [pscustomobject]@{ configurationNamingContext = 'CN=Configuration,DC=example,DC=test' } }
        Mock Get-ADObject { [pscustomobject]@{ tombstoneLifetime = 180 } }
        $script:result = & "$root/active-directory/Get-AdRecoveryReadiness.ps1"
    }
    It 'flags an old krbtgt password, a single domain controller and no Recycle Bin' {
        ($result | Where-Object Check -eq 'krbtgt password age (days)').Status | Should -Be 'REVIEW'
        ($result | Where-Object Check -eq 'Writable domain controllers').Status | Should -Be 'REVIEW'
        ($result | Where-Object Check -eq 'AD Recycle Bin enabled').Status | Should -Be 'REVIEW'
    }
}

Describe 'Get-SpnServiceAccounts' {
    It 'lists findings and skips krbtgt' {
        Mock Get-ADUser {
            [pscustomobject]@{ SamAccountName = 'krbtgt' }
            [pscustomobject]@{ SamAccountName = 'svc'; Enabled = $true; PasswordLastSet = (Get-Date).AddDays(-900); 'msDS-SupportedEncryptionTypes' = 4; adminCount = 1; ServicePrincipalName = @('http/a') }
        }
        $result = @(& "$root/active-directory/Get-SpnServiceAccounts.ps1")
        $result.Count | Should -Be 1
        $result[0].Findings | Should -Be 'old password; AES not configured; privileged (adminCount=1)'
    }
}

Describe 'Get-AppCredentialExpiry' {
    It 'returns expired and expiring credentials only' {
        Mock Get-MgApplication {
            [pscustomobject]@{ DisplayName = 'app'; AppId = 'id'; KeyCredentials = @(); PasswordCredentials = @(
                    [pscustomobject]@{ DisplayName = 'old'; EndDateTime = (Get-Date).AddDays(-2) }
                    [pscustomobject]@{ DisplayName = 'soon'; EndDateTime = (Get-Date).AddDays(10) }
                    [pscustomobject]@{ DisplayName = 'later'; EndDateTime = (Get-Date).AddDays(300) }
                ) }
        }
        $result = @(& "$root/microsoft-365/Get-AppCredentialExpiry.ps1")
        $result.Credential | Should -Be @('old', 'soon')
        $result.Status | Should -Be @('EXPIRED', 'EXPIRING')
    }
}

Describe 'Get-GuestAccountReport' {
    It 'separates pending, never signed in and active guests' {
        Mock Get-MgUser {
            $base = @{ DisplayName = 'g'; Mail = 'g@example.test'; AccountEnabled = $true; CreatedDateTime = Get-Date }
            [pscustomobject]($base + @{ ExternalUserState = 'PendingAcceptance'; SignInActivity = $null })
            [pscustomobject]($base + @{ ExternalUserState = 'Accepted'; SignInActivity = $null })
            [pscustomobject]($base + @{ ExternalUserState = 'Accepted'; SignInActivity = [pscustomobject]@{ LastSignInDateTime = Get-Date } })
        }
        $result = @(& "$root/microsoft-365/Get-GuestAccountReport.ps1")
        $result.Finding | Should -Be @('invitation not accepted', 'no sign-in recorded', '')
    }
}

Describe 'Get-ConditionalAccessSummary' {
    It 'marks a report-only policy as not enforced' {
        Mock Get-MgIdentityConditionalAccessPolicy {
            [pscustomobject]@{ DisplayName = 'p'; State = 'enabledForReportingButNotEnforced'
                Conditions = [pscustomobject]@{ ClientAppTypes = @('all'); Users = [pscustomobject]@{ IncludeUsers = @('All'); IncludeRoles = @(); ExcludeUsers = @('a', 'b'); ExcludeGroups = @() } }
                GrantControls = [pscustomobject]@{ BuiltInControls = @('mfa'); AuthenticationStrength = [pscustomobject]@{ DisplayName = $null } }
            }
        }
        $result = & "$root/microsoft-365/Get-ConditionalAccessSummary.ps1"
        $result.Enforced | Should -BeFalse
        $result.ExcludedUsers | Should -Be 2
        $result.Requires | Should -Be 'mfa'
    }
}

Describe 'Get-MailForwardingReport' {
    It 'reports settings and rules, and UNKNOWN when rules cannot be read' {
        Mock Get-EXOMailbox {
            [pscustomobject]@{ UserPrincipalName = 'a@example.test'; ForwardingSmtpAddress = 'smtp:x@example.test'; ForwardingAddress = $null }
            [pscustomobject]@{ UserPrincipalName = 'b@example.test'; ForwardingSmtpAddress = $null; ForwardingAddress = $null }
        }
        Mock Get-InboxRule { [pscustomobject]@{ Name = 'r'; Enabled = $true; ForwardTo = $null; ForwardAsAttachmentTo = $null; RedirectTo = @('y@example.test') } } -ParameterFilter { $Mailbox -eq 'a@example.test' }
        Mock Get-InboxRule { throw 'denied' } -ParameterFilter { $Mailbox -eq 'b@example.test' }
        $result = @(& "$root/microsoft-365/Get-MailForwardingReport.ps1")
        $result.Status | Should -Be @('FORWARDING', 'FORWARDING', 'UNKNOWN')
    }
}

Describe 'Get-MailForwardingReport with no mailboxes' {
    It 'warns that nothing was checked' {
        Mock Get-EXOMailbox { }
        $output = & "$root/microsoft-365/Get-MailForwardingReport.ps1" 3>&1
        "$output" | Should -BeLike '*nothing was checked*'
    }
}

Describe 'Windows Server checks' {
    It 'flags SMB1' {
        Mock Get-SmbServerConfiguration { [pscustomobject]@{ EnableSMB1Protocol = $true; RequireSecuritySignature = $true; EncryptData = $false } }
        (& "$root/windows-server/Get-SmbSecurityStatus.ps1").Status | Should -Be 'SMB1 ENABLED'
    }
    It 'reports an unreachable SMB server as UNREACHABLE' {
        Mock New-CimSession { throw 'no route' }
        $server = 'x'
        (& "$root/windows-server/Get-SmbSecurityStatus.ps1" -ComputerName $server).Status | Should -BeLike 'UNREACHABLE*'
    }
    It 'lists local administrators' {
        Mock Get-LocalGroupMember { [pscustomobject]@{ Name = 'PC\admin'; ObjectClass = 'User'; PrincipalSource = 'Local' } }
        (& "$root/windows-server/Get-LocalAdministrators.ps1").Member | Should -Be 'PC\admin'
    }
    It 'flags a disk that is nearly full' {
        Mock Get-CimInstance { [pscustomobject]@{ DeviceID = 'C:'; Size = 100GB; FreeSpace = 5GB } }
        (& "$root/windows-server/Get-DiskSpaceReport.ps1").Status | Should -Be 'LOW'
    }
}

Describe 'Test-HttpSecurityHeaders' {
    It 'reports present and missing headers' {
        Mock Invoke-WebRequest { [pscustomobject]@{ Headers = @{ 'X-Frame-Options' = 'DENY' } } }
        $result = & "$root/dns-email/Test-HttpSecurityHeaders.ps1" -Url 'https://example.test'
        ($result | Where-Object Header -eq 'X-Frame-Options').Status | Should -Be 'present'
        ($result | Where-Object Header -eq 'Content-Security-Policy').Status | Should -Be 'missing'
    }
}

# ---------------------------------------------------------------------------
# Azure scripts (scripts/azure): static rules for every script, plus behaviour
# tests with stubbed Az cmdlets. No subscription is contacted.
# ---------------------------------------------------------------------------
Describe 'Azure scripts: rules every script follows' {
    BeforeDiscovery {
        $script:azureScripts = @(Get-ChildItem -Path (Join-Path $PSScriptRoot '..' 'scripts' 'azure') -Recurse -Filter *.ps1 |
                ForEach-Object { @{ Name = $_.Name; Path = $_.FullName } })
    }
    It 'has at least 20 Azure scripts' {
        $azureScripts.Count | Should -BeGreaterOrEqual 20
    }
    It '<Name> parses, has help with an example and a minimum role, and supports -CsvPath and -HtmlReport' -ForEach $azureScripts {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        $ast.ParamBlock.Attributes.TypeName.Name | Should -Contain 'CmdletBinding'
        $ast.ParamBlock.Parameters.Name.VariablePath.UserPath | Should -Contain 'CsvPath'
        $ast.ParamBlock.Parameters.Name.VariablePath.UserPath | Should -Contain 'HtmlReport'
        $help = $ast.GetHelpContent()
        $help.Examples.Count | Should -BeGreaterThan 0
        $help.Notes | Should -Match 'Minimum role:'
        $help.Notes | Should -Match 'Status:'
    }
    It '<Name> calls no Az cmdlet that changes anything' -ForEach $azureScripts {
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$null)
        $commands = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() }
        $writers = @($commands | Where-Object { $_ -match '^(Set|New|Remove|Update|Start|Stop|Restart|Enable|Disable|Add|Register|Unregister|Move|Reset|Grant|Revoke|Clear|Suspend|Resume|Backup|Restore|Import|Publish|Install)-Az' })
        $writers | Should -BeNullOrEmpty
        @($commands | Where-Object { $_ -match '^Invoke-Az' -and $_ -ne 'Invoke-AzCostManagementQuery' }) | Should -BeNullOrEmpty
    }
}

Describe 'Azure scripts: behaviour with stubbed cmdlets' {
    BeforeAll {
        $script:azure = Join-Path $PSScriptRoot '..' 'scripts' 'azure'
        $azStubs = 'Get-AzContext', 'Get-AzNetworkSecurityGroup', 'Get-AzVMUsage', 'Get-AzNetworkUsage', 'Get-AzStorageUsage',
            'Get-AzKeyVault', 'Get-AzKeyVaultSecret', 'Get-AzKeyVaultCertificate', 'Get-AzKeyVaultKey', 'Get-AzSqlServer',
            'Get-AzSqlServerAudit', 'Get-AzSqlServerActiveDirectoryAdministrator', 'Get-AzSqlServerFirewallRule',
            'Get-AzRoleAssignment', 'Get-AzWebApp', 'Get-AzVM', 'Get-AzEffectiveNetworkSecurityGroup', 'Get-AzEffectiveRouteTable',
            'Get-AzResourceLock', 'Get-AzResourceGroup'
        foreach ($name in $azStubs) { Set-Item -Path "function:global:$name" -Value { } }
        # Mocks below filter on -Query, so this stub declares the Search-AzGraph parameters.
        function global:Search-AzGraph { param($Query, $Subscription, $First, $SkipToken) $null = $Query, $Subscription, $First, $SkipToken }
        function global:Get-AzResource { param($ResourceType) $null = $ResourceType }
        Mock Get-AzContext { [pscustomobject]@{ Subscription = [pscustomobject]@{ Id = '00000000-0000-0000-0000-000000000000'; Name = 'test-subscription' } } }
        function script:Page { param([object[]]$Rows) [pscustomobject]@{ Data = $Rows; SkipToken = $null } }
    }

    It 'NSG: RDP from the Internet is CRITICAL, HTTPS is WARN, internal rules are skipped' {
        Mock Get-AzNetworkSecurityGroup {
            [pscustomobject]@{ Name = 'nsg1'; ResourceGroupName = 'rg'; Id = 'nsg1-id'; NetworkInterfaces = @(); Subnets = @([pscustomobject]@{ Id = '/subscriptions/x/resourceGroups/rg/providers/Microsoft.Network/virtualNetworks/vnet/subnets/app' })
                SecurityRules = @(
                    [pscustomobject]@{ Name = 'rdp'; Direction = 'Inbound'; Access = 'Allow'; Priority = 100; Protocol = 'Tcp'; SourceAddressPrefix = @('*'); DestinationPortRange = @('3389') }
                    [pscustomobject]@{ Name = 'web'; Direction = 'Inbound'; Access = 'Allow'; Priority = 110; Protocol = 'Tcp'; SourceAddressPrefix = @('Internet'); DestinationPortRange = @('443') }
                    [pscustomobject]@{ Name = 'vnet'; Direction = 'Inbound'; Access = 'Allow'; Priority = 120; Protocol = '*'; SourceAddressPrefix = @('10.0.0.0/8'); DestinationPortRange = @('*') }
                ) }
        }
        $result = @(& "$azure/network/Get-AzNsgOpenToInternet.ps1")
        $result.Rule | Should -Be @('rdp', 'web')
        $result.Status | Should -Be @('CRITICAL', 'WARN')
        $result[0].AttachedTo | Should -Be 'subnet:vnet/app'
    }

    It 'Quota: 95% is CRITICAL, 80% is WARN, unused quotas are hidden' {
        Mock Get-AzVMUsage {
            [pscustomobject]@{ Name = [pscustomobject]@{ LocalizedValue = 'Total Regional vCPUs' }; CurrentValue = 95; Limit = 100 }
            [pscustomobject]@{ Name = [pscustomobject]@{ LocalizedValue = 'Standard DSv5 Family vCPUs' }; CurrentValue = 8; Limit = 10 }
            [pscustomobject]@{ Name = [pscustomobject]@{ LocalizedValue = 'Dedicated hosts' }; CurrentValue = 0; Limit = 10 }
        }
        Mock Get-AzNetworkUsage { [pscustomobject]@{ ResourceType = 'Virtual Networks'; CurrentValue = 1; Limit = 1000 } }
        Mock Get-AzStorageUsage { throw 'denied' }
        $result = @(& "$azure/governance/Get-AzQuotaUsage.ps1" -Location westeurope)
        ($result | Where-Object Quota -eq 'Total Regional vCPUs').Status | Should -Be 'CRITICAL'
        ($result | Where-Object Quota -eq 'Standard DSv5 Family vCPUs').Status | Should -Be 'WARN'
        ($result | Where-Object Quota -eq 'Virtual Networks').Status | Should -Be 'OK'
        ($result | Where-Object Provider -eq 'Storage').Status | Should -Be 'UNKNOWN'
        $result.Quota | Should -Not -Contain 'Dedicated hosts'
    }

    It 'Storage: anonymous access is CRITICAL, shared key alone is WARN, a locked-down account is OK' {
        Mock Search-AzGraph {
            Page @(
                [pscustomobject]@{ subscriptionId = 's'; resourceGroup = 'rg'; name = 'open'; kind = 'StorageV2'; id = 'a'; publicBlob = 'true'; sharedKey = ''; tls = 'TLS1_2'; httpsOnly = 'true'; publicNetwork = ''; defaultAction = 'Allow' }
                [pscustomobject]@{ subscriptionId = 's'; resourceGroup = 'rg'; name = 'keys'; kind = 'StorageV2'; id = 'b'; publicBlob = 'false'; sharedKey = 'true'; tls = 'TLS1_2'; httpsOnly = 'true'; publicNetwork = 'Disabled'; defaultAction = 'Deny' }
                [pscustomobject]@{ subscriptionId = 's'; resourceGroup = 'rg'; name = 'good'; kind = 'StorageV2'; id = 'c'; publicBlob = 'false'; sharedKey = 'false'; tls = 'TLS1_2'; httpsOnly = 'true'; publicNetwork = 'Disabled'; defaultAction = 'Deny' }
            )
        }
        $result = @(& "$azure/security/Get-AzStorageSecurityReport.ps1")
        $result.Status | Should -Be @('CRITICAL', 'WARN', 'OK')
    }

    It 'Orphaned resources: an unattached disk idle past -StaleDays is CRITICAL' {
        Mock Search-AzGraph { Page @([pscustomobject]@{ subscriptionId = 's'; resourceGroup = 'rg'; name = 'disk1'; location = 'westeurope'; id = 'd'; detail = 'Premium_LRS 128 GB'; changed = (Get-Date).AddDays(-120); created = (Get-Date).AddDays(-400) }) } -ParameterFilter { $Query -like '*microsoft.compute/disks*' }
        Mock Search-AzGraph { Page @() }
        $result = @(& "$azure/cost/Get-AzOrphanedResources.ps1" -StaleDays 60)
        $result.Count | Should -Be 1
        $result[0].Status | Should -Be 'CRITICAL'
        $result[0].IdleDays | Should -BeGreaterOrEqual 119
    }

    It 'VM backup coverage: running VM without backup is CRITICAL, stale recovery point is CRITICAL, fresh is OK' {
        Mock Search-AzGraph {
            Page @(
                [pscustomobject]@{ id = '/subscriptions/s/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm1'; subscriptionId = 's'; resourceGroup = 'rg'; name = 'vm1'; powerState = 'PowerState/running' }
                [pscustomobject]@{ id = '/subscriptions/s/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm2'; subscriptionId = 's'; resourceGroup = 'rg'; name = 'vm2'; powerState = 'PowerState/running' }
                [pscustomobject]@{ id = '/subscriptions/s/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm3'; subscriptionId = 's'; resourceGroup = 'rg'; name = 'vm3'; powerState = 'PowerState/deallocated' }
            )
        } -ParameterFilter { $Query -like 'resources*' }
        Mock Search-AzGraph {
            Page @(
                [pscustomobject]@{ vmId = '/subscriptions/s/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm2'; vault = 'rsv'; lastRecoveryPoint = (Get-Date).AddDays(-3); protectionState = 'Protected' }
                [pscustomobject]@{ vmId = '/subscriptions/s/resourcegroups/rg/providers/microsoft.compute/virtualmachines/vm3'; vault = 'rsv'; lastRecoveryPoint = (Get-Date).AddHours(-2); protectionState = 'Protected' }
            )
        } -ParameterFilter { $Query -like 'recoveryservicesresources*' }
        $result = @(& "$azure/compute/Get-AzVmBackupCoverage.ps1")
        $result.Status | Should -Be @('CRITICAL', 'CRITICAL', 'OK')
        $result[0].Finding | Should -Be 'no Azure Backup protection'
    }

    It 'Key Vault: expired secret is CRITICAL, purge protection off is WARN, unreadable items are UNKNOWN' {
        Mock Get-AzKeyVault { [pscustomobject]@{ VaultName = 'kv1'; ResourceGroupName = 'rg'; EnableSoftDelete = $true; EnablePurgeProtection = $null; EnableRbacAuthorization = $true; PublicNetworkAccess = 'Enabled' } }
        Mock Get-AzKeyVaultCertificate { }
        Mock Get-AzKeyVaultKey { }
        Mock Get-AzKeyVaultSecret {
            [pscustomobject]@{ Name = 'old'; Enabled = $true; Expires = (Get-Date).AddDays(-1) }
            [pscustomobject]@{ Name = 'later'; Enabled = $true; Expires = (Get-Date).AddDays(400) }
            [pscustomobject]@{ Name = 'off'; Enabled = $false; Expires = (Get-Date).AddDays(-30) }
        }
        $result = @(& "$azure/security/Get-AzKeyVaultExpiryReport.ps1")
        $result.Kind | Should -Be @('Vault settings', 'Secret')
        $result.Status | Should -Be @('WARN', 'CRITICAL')

        Mock Get-AzKeyVaultSecret { throw 'Forbidden' }
        (& "$azure/security/Get-AzKeyVaultExpiryReport.ps1" | Where-Object Kind -eq 'Items').Status | Should -Be 'UNKNOWN'
    }

    It 'SQL: an any-IP firewall rule and auditing off are CRITICAL' {
        Mock Get-AzSqlServer { [pscustomobject]@{ ServerName = 'sql1'; ResourceGroupName = 'rg'; MinimalTlsVersion = '1.2'; PublicNetworkAccess = 'Enabled' } }
        Mock Get-AzSqlServerAudit { [pscustomobject]@{ BlobStorageTargetState = 'Disabled'; LogAnalyticsTargetState = 'Disabled'; EventHubTargetState = 'Disabled' } }
        Mock Get-AzSqlServerActiveDirectoryAdministrator { [pscustomobject]@{ DisplayName = 'sql-admins' } }
        Mock Get-AzSqlServerFirewallRule {
            [pscustomobject]@{ FirewallRuleName = 'AllowAllWindowsAzureIps'; StartIpAddress = '0.0.0.0'; EndIpAddress = '0.0.0.0' }
            [pscustomobject]@{ FirewallRuleName = 'everyone'; StartIpAddress = '0.0.0.0'; EndIpAddress = '255.255.255.255' }
            [pscustomobject]@{ FirewallRuleName = 'office'; StartIpAddress = '203.0.113.10'; EndIpAddress = '203.0.113.10' }
        }
        $result = @(& "$azure/security/Get-AzSqlSecurityReport.ps1")
        ($result | Where-Object Item -eq 'Firewall rule AllowAllWindowsAzureIps').Status | Should -Be 'WARN'
        ($result | Where-Object Item -eq 'Firewall rule everyone').Status | Should -Be 'CRITICAL'
        $result.Item | Should -Not -Contain 'Firewall rule office'
        $server = $result | Where-Object Item -eq 'Server settings'
        $server.Status | Should -Be 'CRITICAL'
        $server.Finding | Should -BeLike '*server auditing off*'
    }

    It 'RBAC: a guest Owner is CRITICAL and an orphaned assignment is WARN' {
        Mock Get-AzRoleAssignment {
            [pscustomobject]@{ RoleDefinitionName = 'Owner'; DisplayName = 'guest'; SignInName = 'g_example.test#EXT#@tenant.example'; ObjectType = 'User'; Scope = '/subscriptions/00000000-0000-0000-0000-000000000000/resourceGroups/rg'; ObjectId = '1' }
            [pscustomobject]@{ RoleDefinitionName = 'Contributor'; DisplayName = ''; SignInName = $null; ObjectType = 'Unknown'; Scope = '/subscriptions/00000000-0000-0000-0000-000000000000'; ObjectId = '2' }
            [pscustomobject]@{ RoleDefinitionName = 'Contributor'; DisplayName = 'Ops'; SignInName = $null; ObjectType = 'Group'; Scope = '/subscriptions/00000000-0000-0000-0000-000000000000'; ObjectId = '3' }
            [pscustomobject]@{ RoleDefinitionName = 'Reader'; DisplayName = 'Auditors'; SignInName = $null; ObjectType = 'Group'; Scope = '/subscriptions/00000000-0000-0000-0000-000000000000'; ObjectId = '4' }
        }
        $result = @(& "$azure/security/Get-AzPrivilegedRoleAssignments.ps1")
        $result.Status | Should -Be @('CRITICAL', 'WARN', 'OK')
        $result.DisplayName | Should -Not -Contain 'Auditors'
    }

    It 'App Service: HTTP allowed and an out-of-support runtime are CRITICAL' {
        Mock Get-AzWebApp {
            [pscustomobject]@{ Name = 'app1'; ResourceGroup = 'rg'; Kind = 'app,linux'; HttpsOnly = $false; PublicNetworkAccess = 'Enabled'
                SiteConfig = [pscustomobject]@{ MinTlsVersion = '1.2'; FtpsState = 'FtpsOnly'; RemoteDebuggingEnabled = $false; LinuxFxVersion = 'NODE|16-lts'; PhpVersion = ''; PythonVersion = ''; NodeVersion = ''; NetFrameworkVersion = 'v4.0'; IpSecurityRestrictions = @() } }
        }
        $result = @(& "$azure/security/Get-AzAppServiceSecurity.ps1")
        $result[0].Runtime | Should -Be 'NODE|16'
        $result[0].Status | Should -Be 'CRITICAL'
        $result[0].Findings | Should -BeLike '*HTTPS-only off*NODE|16 out of support*'
    }

    It 'VM connectivity: denied RDP is CRITICAL and allowed SSH from the Internet is WARN' {
        Mock Get-AzVM { [pscustomobject]@{ NetworkProfile = [pscustomobject]@{ NetworkInterfaces = @([pscustomobject]@{ Id = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Network/networkInterfaces/nic1' }) } } }
        Mock Get-AzEffectiveNetworkSecurityGroup {
            [pscustomobject]@{ EffectiveSecurityRules = @(
                    [pscustomobject]@{ Name = 'ssh'; Direction = 'Inbound'; Access = 'Allow'; Priority = 100; Protocol = 'Tcp'; DestinationPortRange = @('22-22'); SourceAddressPrefix = @('Internet'); ExpandedSourceAddressPrefix = @() }
                    [pscustomobject]@{ Name = 'DenyAllInBound'; Direction = 'Inbound'; Access = 'Deny'; Priority = 65500; Protocol = 'All'; DestinationPortRange = @('0-65535'); SourceAddressPrefix = @('0.0.0.0/0'); ExpandedSourceAddressPrefix = @() }
                ) }
        }
        Mock Get-AzEffectiveRouteTable { [pscustomobject]@{ State = 'Active'; Source = 'Default'; AddressPrefix = @('0.0.0.0/0'); NextHopType = 'Internet'; NextHopIpAddress = @() } }
        $rdp = & "$azure/compute/Test-AzVmConnectivity.ps1" -ResourceGroupName rg -VmName vm1 -Port 3389
        $rdp.Status | Should -Be 'CRITICAL'
        $rdp.Rule | Should -Be 'DenyAllInBound'
        $ssh = & "$azure/compute/Test-AzVmConnectivity.ps1" -ResourceGroupName rg -VmName vm1 -Port 22
        $ssh.Status | Should -Be 'WARN'
        $ssh.NextHop | Should -Be 'Internet'
    }

    It 'Resource locks: a Key Vault with no lock is CRITICAL; a lock on its resource group makes it OK' {
        Mock Get-AzResourceGroup { [pscustomobject]@{ ResourceGroupName = 'rg'; ResourceId = '/subscriptions/s/resourceGroups/rg' } }
        Mock Get-AzResource { [pscustomobject]@{ Name = 'kv1'; ResourceGroupName = 'rg'; ResourceId = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.KeyVault/vaults/kv1' } } -ParameterFilter { $ResourceType -eq 'Microsoft.KeyVault/vaults' }
        Mock Get-AzResource { }
        Mock Get-AzResourceLock { }
        $result = @(& "$azure/governance/Get-AzResourceLockReport.ps1")
        ($result | Where-Object Name -eq 'kv1').Status | Should -Be 'CRITICAL'
        Mock Get-AzResourceLock { [pscustomobject]@{ Name = 'nodelete'; LockId = '/subscriptions/s/resourceGroups/rg/providers/Microsoft.Authorization/locks/nodelete'; Properties = [pscustomobject]@{ level = 'CanNotDelete' } } }
        $result = @(& "$azure/governance/Get-AzResourceLockReport.ps1")
        $result.Status | Should -Not -Contain 'CRITICAL'
    }

    It 'writes a CSV and an HTML report with colour-coded verdicts' {
        Mock Search-AzGraph { Page @([pscustomobject]@{ subscriptionId = 's'; resourceGroup = 'rg'; name = 'vm<1>'; type = 'microsoft.compute/virtualmachines'; location = 'westeurope'; tags = $null; id = 'x' }) }
        $csv = Join-Path $TestDrive 'inventory.csv'
        $html = Join-Path $TestDrive 'inventory.html'
        $result = & "$azure/governance/Get-AzResourceInventory.ps1" -RequiredTag Owner -CsvPath $csv -HtmlReport $html
        $result.Status | Should -Be 'WARN'
        (Import-Csv $csv).Name | Should -Be 'vm<1>'
        $page = Get-Content $html -Raw
        $page | Should -BeLike '*<td style="background:#fff3cd">WARN</td>*'
        $page | Should -BeLike '*vm&lt;1&gt;*'
    }
}
