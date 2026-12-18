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

# ---------------------------------------------------------------------------------------------
# Windows Server and IIS scripts: structure checks for every script in the list, plus behaviour
# tests with stubbed cmdlets. Nothing here contacts a server.
# ---------------------------------------------------------------------------------------------
Describe 'Windows Server and IIS script list' {
    BeforeDiscovery {
        $script:winIisScripts = @(
            'windows-server/Compare-SecurityBaseline.ps1'
            'windows-server/Get-BackupReadiness.ps1'
            'windows-server/Get-BitLockerStatus.ps1'
            'windows-server/Get-DiskCleanupCandidates.ps1'
            'windows-server/Get-EventLogTriage.ps1'
            'windows-server/Get-FailoverClusterHealth.ps1'
            'windows-server/Get-FirewallRuleReview.ps1'
            'windows-server/Get-HyperVInventory.ps1'
            'windows-server/Get-InstalledSoftwareInventory.ps1'
            'windows-server/Get-ListeningPorts.ps1'
            'windows-server/Get-PatchCompliance.ps1'
            'windows-server/Get-PrintSpoolerExposure.ps1'
            'windows-server/Get-ScheduledTaskAudit.ps1'
            'windows-server/Get-ServerHealthSnapshot.ps1'
            'windows-server/Get-ServiceAccountAudit.ps1'
            'windows-server/Get-SmbShareAudit.ps1'
            'windows-server/Get-TlsProtocolConfiguration.ps1'
            'windows-server/Get-UnexpectedShutdownReport.ps1'
            'windows-server/Test-DnsResolution.ps1'
            'windows-server/Test-InPlaceUpgradeReadiness.ps1'
            'windows-server/Test-NetworkPath.ps1'
            'windows-server/Test-ServiceCertificateBinding.ps1'
            'windows-server/Test-TimeSync.ps1'
            'iis/Get-IisAppPoolHealth.ps1'
            'iis/Get-IisLogErrorSummary.ps1'
            'iis/Get-IisTlsBindingReport.ps1'
            'iis/Test-IisConfigDrift.ps1'
            'iis/Test-WebConfigSecurity.ps1'
        ) | ForEach-Object { @{ Rel = $_ } }
    }

    It '<Rel> parses and has CmdletBinding, help, -CsvPath and -HtmlReport' -ForEach $winIisScripts {
        $file = Join-Path $PSScriptRoot '..' 'scripts' $Rel
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$tokens, [ref]$errors)
        $errors | Should -BeNullOrEmpty
        @($ast.ParamBlock.Attributes | Where-Object { $_.TypeName.Name -eq 'CmdletBinding' }).Count | Should -Be 1
        $help = $ast.GetHelpContent()
        $help.Synopsis | Should -Not -BeNullOrEmpty
        $help.Examples.Count | Should -BeGreaterThan 0
        $help.Notes | Should -Match 'Rights'
        $help.Notes | Should -Match 'Not tested on Windows yet'
        $params = @($ast.ParamBlock.Parameters | ForEach-Object { $_.Name.VariablePath.UserPath })
        $params | Should -Contain 'CsvPath'
        $params | Should -Contain 'HtmlReport'
        (Get-Content -LiteralPath $file -Raw) | Should -Not -Match '[^\x00-\x7F]'
    }

    It 'Test-IisConfigDrift is the only script that can change state, and it supports -WhatIf' {
        $file = Join-Path $PSScriptRoot '..' 'scripts' 'iis' 'Test-IisConfigDrift.ps1'
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($file, [ref]$null, [ref]$null)
        $binding = $ast.ParamBlock.Attributes | Where-Object { $_.TypeName.Name -eq 'CmdletBinding' }
        @($binding.NamedArguments.ArgumentName) | Should -Contain 'SupportsShouldProcess'
    }
}

Describe 'Windows Server behaviour' {
    BeforeAll {
        foreach ($name in 'Get-WinEvent', 'Get-NetTCPConnection', 'Get-NetUDPEndpoint', 'Get-ScheduledTask', 'Get-ScheduledTaskInfo',
            'Get-BitLockerVolume', 'Get-WindowsFeature', 'Get-Printer', 'Get-Service') {
            Set-Item -Path "function:global:$name" -Value { }
        }
        function global:Get-CimInstance { param($ClassName, $Filter, $Namespace) $null = $ClassName, $Filter, $Namespace }
        Mock Start-Sleep { }
    }

    It 'health snapshot flags high memory, a stopped service and long uptime' {
        Mock Get-CimInstance {
            [pscustomobject]@{ LoadPercentage = 20; TotalVisibleMemorySize = 1000; FreePhysicalMemory = 20; LastBootUpTime = (Get-Date).AddDays(-100)
                Caption = 'Windows Server'; DeviceID = 'C:'; Size = 100GB; FreeSpace = 50GB; Name = 'AppSvc' }
        }
        $r = @(& "$root/windows-server/Get-ServerHealthSnapshot.ps1")
        ($r | Where-Object Check -eq 'CPU load %').Status | Should -Be 'OK'
        ($r | Where-Object Check -eq 'Memory in use %').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Check -eq 'Automatic services not running').Status | Should -Be 'WARN'
        ($r | Where-Object Check -eq 'Uptime days').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Check -like 'Disk C:*').Status | Should -Be 'OK'
    }

    It 'event log triage explains an unclean restart as CRITICAL' {
        Mock Get-WinEvent { [pscustomobject]@{ LogName = 'System'; ProviderName = 'Microsoft-Windows-Kernel-Power'; Id = 41; Level = 1; TimeCreated = Get-Date; Message = 'The system has rebooted without cleanly shutting down first.' } }
        $r = @(& "$root/windows-server/Get-EventLogTriage.ps1" -LogName System)
        $r[0].Status | Should -Be 'CRITICAL'
        $r[0].Meaning | Should -BeLike '*without shutting down cleanly*'
    }

    It 'patch compliance reports an old build and a missing KB' {
        Mock Get-ItemProperty { [pscustomobject]@{ ProductName = 'Windows Server 2022 Standard'; CurrentBuild = '20348'; UBR = 100 } }
        Mock Get-CimInstance { [pscustomobject]@{ HotFixID = 'KB5000001'; InstalledOn = (Get-Date).AddDays(-90).ToString('M/d/yyyy', [Globalization.CultureInfo]::InvariantCulture); Description = 'Security Update' } }
        $r = @(& "$root/windows-server/Get-PatchCompliance.ps1" -MinimumBuild 20348.2849 -RequiredKB KB5099999)
        ($r | Where-Object Check -eq 'Minimum build').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Check -eq 'Required KB5099999').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Check -eq 'Days since last update').Status | Should -Be 'CRITICAL'
    }

    It 'service account audit flags an unquoted path and a named account' {
        Mock Get-CimInstance {
            [pscustomobject]@{ Name = 'appsvc'; DisplayName = 'App'; StartName = 'CONTOSO\svc-app'; StartMode = 'Auto'; State = 'Running'; PathName = 'C:\Program Files\App X\svc.exe -run' }
            [pscustomobject]@{ Name = 'wuauserv'; DisplayName = 'Windows Update'; StartName = 'LocalSystem'; StartMode = 'Manual'; State = 'Running'; PathName = 'C:\Windows\system32\svchost.exe -k netsvcs' }
        }
        $r = @(& "$root/windows-server/Get-ServiceAccountAudit.ps1")
        ($r | Where-Object Service -like 'appsvc*').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Service -like 'appsvc*').Fix | Should -BeLike '*gMSA*'
        ($r | Where-Object Service -like 'wuauserv*').Status | Should -Be 'OK'
    }

    It 'listening ports flags Telnet on all addresses' {
        Mock Get-Process { [pscustomobject]@{ Id = 4242; ProcessName = 'telnetd'; Path = 'C:\telnet\telnetd.exe' } }
        Mock Get-CimInstance { }
        Mock Get-NetTCPConnection {
            [pscustomobject]@{ LocalAddress = '0.0.0.0'; LocalPort = 23; OwningProcess = 4242 }
            [pscustomobject]@{ LocalAddress = '127.0.0.1'; LocalPort = 8080; OwningProcess = 4242 }
        }
        $r = @(& "$root/windows-server/Get-ListeningPorts.ps1" -TcpOnly)
        ($r | Where-Object Port -eq 23).Status | Should -Be 'CRITICAL'
        ($r | Where-Object Port -eq 8080).Status | Should -Be 'OK'
    }

    It 'scheduled task audit flags a SYSTEM task that runs from a user folder' {
        Mock Get-ScheduledTask {
            [pscustomobject]@{ TaskPath = '\'; TaskName = 'Updater'; State = 'Ready'
                Principal = [pscustomobject]@{ UserId = 'SYSTEM'; LogonType = 'ServiceAccount'; RunLevel = 'Highest' }
                Actions = @([pscustomobject]@{ Execute = 'C:\Users\Public\updater.exe'; Arguments = '' }) }
        }
        Mock Get-ScheduledTaskInfo { [pscustomobject]@{ LastRunTime = Get-Date; LastTaskResult = 0; NextRunTime = (Get-Date).AddDays(1) } }
        $r = @(& "$root/windows-server/Get-ScheduledTaskAudit.ps1")
        $r[0].Status | Should -Be 'CRITICAL'
    }

    It 'BitLocker status flags suspended protection without a recovery password' {
        Mock Get-BitLockerVolume { [pscustomobject]@{ MountPoint = 'C:'; VolumeType = 'OperatingSystem'; ProtectionStatus = 'Off'; VolumeStatus = 'FullyEncrypted'; EncryptionPercentage = 100; EncryptionMethod = 'XtsAes256'; KeyProtector = @([pscustomobject]@{ KeyProtectorType = 'Tpm' }) } }
        $r = @(& "$root/windows-server/Get-BitLockerStatus.ps1")
        $r[0].Status | Should -Be 'CRITICAL'
        $r[0].Fix | Should -BeLike '*Resume-BitLocker*'
    }

    It 'print spooler exposure flags a running spooler on a domain controller' {
        Mock Get-Service { [pscustomobject]@{ Status = 'Running'; StartType = 'Automatic' } }
        Mock Get-CimInstance { [pscustomobject]@{ DomainRole = 5 } }
        Mock Get-WindowsFeature { [pscustomobject]@{ Installed = $false } }
        Mock Get-Printer { }
        Mock Get-ItemProperty { }
        $r = @(& "$root/windows-server/Get-PrintSpoolerExposure.ps1")
        ($r | Where-Object Check -eq 'Print Spooler').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Check -eq 'Point and Print prompts').Status | Should -Be 'OK'
    }
}

Describe 'IIS behaviour (sample files, no IIS needed)' {
    It 'web.config review finds an inline password and debug mode without printing the secret' {
        $dir = Join-Path $TestDrive 'site'
        New-Item -ItemType Directory -Path $dir | Out-Null
        @'
<configuration>
  <connectionStrings><add name="Main" connectionString="Server=db;Database=x;User Id=app;Password=NotARealSecret1;" /></connectionStrings>
  <system.web><compilation debug="true" /><customErrors mode="Off" /></system.web>
</configuration>
'@ | Set-Content -LiteralPath (Join-Path $dir 'web.config')
        $r = @(& "$root/iis/Test-WebConfigSecurity.ps1" -Path $dir)
        ($r | Where-Object Finding -like '*inline password*').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Finding -eq 'compilation debug="true"').Status | Should -Be 'WARN'
        ($r | Out-String) | Should -Not -BeLike '*NotARealSecret1*'
    }

    It 'IIS log summary counts 5xx and flags 503 as CRITICAL' {
        $dir = Join-Path $TestDrive 'W3SVC1'
        New-Item -ItemType Directory -Path $dir | Out-Null
        @(
            '#Software: Microsoft Internet Information Services 10.0'
            '#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port cs-username c-ip cs(User-Agent) sc-status sc-substatus sc-win32-status time-taken'
            '2026-12-17 10:00:00 10.0.0.1 GET /ok - 443 - 10.0.0.9 Agent 200 0 0 15'
            '2026-12-17 10:00:01 10.0.0.1 GET /api/orders - 443 - 10.0.0.9 Agent 503 0 0 5'
            '2026-12-17 10:00:02 10.0.0.1 GET /api/orders - 443 - 10.0.0.9 Agent 503 0 0 7'
            '2026-12-17 10:00:03 10.0.0.1 GET /missing - 443 - 10.0.0.9 Agent 404 0 2 1'
        ) | Set-Content -LiteralPath (Join-Path $dir 'u_ex261217.log')
        $r = @(& "$root/iis/Get-IisLogErrorSummary.ps1" -LogPath $dir)
        $summary = $r | Where-Object Row -eq 'Summary'
        $summary.Count | Should -Be 4
        $summary.Status | Should -Be 'CRITICAL'
        ($r | Where-Object Code -eq '503.0').Count | Should -Be 2
        ($r | Where-Object Code -eq '503.0').Status | Should -Be 'CRITICAL'
        ($r | Where-Object Code -eq '404.0').Status | Should -Be 'OK'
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
