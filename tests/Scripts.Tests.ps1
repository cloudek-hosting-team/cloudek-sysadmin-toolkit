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
