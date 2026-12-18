# Tests for scripts/active-directory with stubbed cmdlets: no directory, DC or DNS server is contacted.

BeforeDiscovery {
    $adRoot = Join-Path $PSScriptRoot '..' 'scripts' 'active-directory'
    $script:adScripts = @(Get-ChildItem -LiteralPath $adRoot -Recurse -Filter '*.ps1' | Where-Object { $_.Directory.Name -ne 'common' } |
            ForEach-Object { @{ Name = $_.BaseName; Path = $_.FullName } })
    $script:smokeScripts = @($script:adScripts | Where-Object { $_.Name -ne 'Invoke-AdHealthCheck' } | Where-Object {
            $command = Get-Command -Name $_.Path
            -not @($command.Parameters.Values | Where-Object { @($_.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count }).Count
        })
}

BeforeAll {
    $script:ad = Join-Path $PSScriptRoot '..' 'scripts' 'active-directory'
    $stubs = 'Get-ADForest', 'Get-ADDomain', 'Get-ADDomainController', 'Get-ADUser', 'Get-ADComputer', 'Get-ADGroup', 'Get-ADGroupMember',
    'Get-ADObject', 'Get-ADRootDSE', 'Get-ADOptionalFeature', 'Get-ADOrganizationalUnit', 'Get-ADReplicationPartnerMetadata',
    'Get-ADReplicationFailure', 'Get-ADReplicationAttributeMetadata', 'Get-ADReplicationSite', 'Get-ADReplicationSubnet',
    'Get-ADReplicationSiteLink', 'Get-ADServiceAccount', 'Get-ADDefaultDomainPasswordPolicy', 'Get-ADFineGrainedPasswordPolicy',
    'Restore-ADObject', 'Test-ComputerSecureChannel', 'Get-CimInstance', 'Invoke-CimMethod', 'Get-WinEvent', 'Resolve-DnsName'
    foreach ($name in $stubs) { Set-Item -Path "function:global:$name" -Value { } }
    # Mocks below filter on these parameters, so the stub has to declare them.
    function global:Get-ADObject {
        param($Identity, $LDAPFilter, $Filter, $SearchBase, $SearchScope, $Properties, $Server, $ResultSetSize, [switch]$IncludeDeletedObjects, [Parameter(ValueFromRemainingArguments)]$Rest)
        $null = $Identity, $LDAPFilter, $Filter, $SearchBase, $SearchScope, $Properties, $Server, $ResultSetSize, $IncludeDeletedObjects, $Rest
    }
    # The helpers must exist in this scope before they can be mocked.
    . (Join-Path $script:ad 'common' 'AdToolkit.Common.ps1')

        $script:dc = 'dc1.example.test'
    Mock Import-Module { }
    Mock Get-ADForest { [pscustomobject]@{ Name = 'example.test'; RootDomain = 'example.test'; Domains = @('example.test'); ForestMode = 'Windows2016Forest'; SchemaMaster = 'dc1.example.test'; DomainNamingMaster = 'dc1.example.test'; Sites = @('HQ') } }
    Mock Get-ADDomain {
        [pscustomobject]@{ DNSRoot = 'example.test'; NetBIOSName = 'EXAMPLE'; DistinguishedName = 'DC=example,DC=test'; DomainSID = [pscustomobject]@{ Value = 'S-1-5-21-1-2-3' }
            PDCEmulator = 'dc1.example.test'; RIDMaster = 'dc1.example.test'; InfrastructureMaster = 'dc1.example.test'; DomainMode = 'Windows2016Domain'
            DomainControllersContainer = 'OU=Domain Controllers,DC=example,DC=test'; UsersContainer = 'CN=Users,DC=example,DC=test'; ComputersContainer = 'CN=Computers,DC=example,DC=test' }
    }
    Mock Get-ADDomainController {
        foreach ($n in 1, 2) {
            [pscustomobject]@{ HostName = "dc$n.example.test"; Name = "DC$n"; Site = 'HQ'; IsGlobalCatalog = $true; IsReadOnly = $false; OperatingSystem = 'Windows Server 2022 Standard'
                OperatingSystemVersion = '10.0 (20348)'; IPv4Address = "10.0.0.$n"; NTDSSettingsObjectDN = "CN=NTDS Settings,CN=DC$n,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=test"; OperationMasterRoles = @() }
        }
    }
    Mock Get-ADRootDSE { [pscustomobject]@{ configurationNamingContext = 'CN=Configuration,DC=example,DC=test'; schemaNamingContext = 'CN=Schema,CN=Configuration,DC=example,DC=test'; namingContexts = @('DC=example,DC=test') } }
    Mock Get-ADOptionalFeature { [pscustomobject]@{ EnabledScopes = @('x') } }
    Mock Get-ADUser { [pscustomobject]@{ SamAccountName = 'user1'; Name = 'user1'; Enabled = $true; DistinguishedName = 'CN=user1,CN=Users,DC=example,DC=test'; PasswordLastSet = (Get-Date).AddDays(-10); whenCreated = (Get-Date).AddDays(-1000); userAccountControl = 512; adminCount = $null; LastLogonTimestamp = (Get-Date).AddDays(-1).ToFileTime() } }
    Mock Get-ADComputer { [pscustomobject]@{ Name = 'PC1'; SamAccountName = 'PC1$'; Enabled = $true; DistinguishedName = 'CN=PC1,CN=Computers,DC=example,DC=test'; whenCreated = (Get-Date).AddDays(-1000); OperatingSystem = 'Windows Server 2019 Standard'; userAccountControl = 4096; PasswordLastSet = (Get-Date).AddDays(-5); LastLogonTimestamp = (Get-Date).AddDays(-1).ToFileTime(); DNSHostName = 'pc1.example.test' } }
    Mock Get-ADGroup { [pscustomobject]@{ Name = 'Group1'; SamAccountName = 'Group1'; DistinguishedName = 'CN=Group1,CN=Users,DC=example,DC=test'; objectSid = "S-1-5-21-1-2-3-1200"; member = @(); memberOf = @(); whenCreated = (Get-Date).AddDays(-1000); GroupCategory = 'Security' } }
    Mock Get-ADGroupMember { }
    Mock Get-ADObject {
        [pscustomobject]@{ Name = 'obj'; DistinguishedName = 'CN=obj,DC=example,DC=test'; objectClass = 'user'; ObjectGUID = [guid]::Empty; objectVersion = 88; rIDAvailablePool = 4611686014132422708
            nTSecurityDescriptor = [pscustomobject]@{ Access = @() }; gPLink = ''; whenChanged = Get-Date; whenCreated = (Get-Date).AddDays(-1000); lDAPDisplayName = 'msLAPS-PasswordExpirationTime' }
    }
    Mock Get-ADOrganizationalUnit { [pscustomobject]@{ Name = 'Staff'; DistinguishedName = 'OU=Staff,DC=example,DC=test'; ProtectedFromAccidentalDeletion = $true; gPLink = ''; gPOptions = 0 } }
    Mock Get-ADDefaultDomainPasswordPolicy { [pscustomobject]@{ MinPasswordLength = 14; ComplexityEnabled = $true; LockoutThreshold = 10; ReversibleEncryptionEnabled = $false; PasswordHistoryCount = 24; MaxPasswordAge = '00:00:00' } }
    foreach ($name in 'Get-ADReplicationPartnerMetadata', 'Get-ADReplicationFailure', 'Get-ADReplicationAttributeMetadata', 'Get-ADReplicationSite', 'Get-ADReplicationSubnet', 'Get-ADReplicationSiteLink', 'Get-ADServiceAccount', 'Get-ADFineGrainedPasswordPolicy', 'Restore-ADObject') {
        Mock $name { }
    }
    Mock Test-ComputerSecureChannel { $true }
    Mock Get-CimInstance { [pscustomobject]@{ Name = 'SYSVOL'; State = 4; DeviceID = 'C:'; Size = 100GB; FreeSpace = 60GB; LastBootUpTime = (Get-Date).AddDays(-3); EnableSMB1Protocol = $false; RequireSecuritySignature = $true; EncryptData = $false } }
    Mock Get-AdRegistryValue { $null }
    Mock Get-AdWinEvent { }
    Mock Get-AdServiceState { foreach ($n in $Name) { [pscustomobject]@{ Name = $n; State = 'Running'; StartMode = 'Auto' } } }
    Mock Invoke-AdExternalCommand { }
    Mock Test-AdTcpPort { $true }
    Mock Resolve-AdDnsRecord { }

    function script:New-Ace([string]$Sid, [string]$Rights, [string]$ObjectType = '00000000-0000-0000-0000-000000000000') {
        [pscustomobject]@{ IdentityReference = $Sid; ActiveDirectoryRights = $Rights; AccessControlType = 'Allow'; ObjectType = $ObjectType; InheritedObjectType = '00000000-0000-0000-0000-000000000000'; IsInherited = $false }
    }
}

Describe 'Active Directory script conventions' {
    It 'has at least 40 scripts' {
        $adScripts.Count | Should -BeGreaterOrEqual 40
    }

    It '<Name> has full help, CmdletBinding, report parameters and the shared helper' -ForEach $adScripts {
        $text = Get-Content -LiteralPath $Path -Raw
        foreach ($section in '.SYNOPSIS', '.DESCRIPTION', '.EXAMPLE', '.NOTES') { $text | Should -Match ([regex]::Escape($section)) }
        $text | Should -Match 'Minimum rights'
        $text | Should -Match '\[CmdletBinding\('
        $text | Should -Match 'AdToolkit\.Common\.ps1'
        $command = Get-Command -Name $Path
        $command.Parameters.Keys | Should -Contain 'HtmlReport'
        $command.Parameters.Keys | Should -Contain 'CsvPath'
        foreach ($parameter in ($command.Parameters.Keys | Where-Object { $_ -notin [System.Management.Automation.PSCmdlet]::CommonParameters -and $_ -notin [System.Management.Automation.PSCmdlet]::OptionalCommonParameters })) {
            $text | Should -Match "\.PARAMETER $parameter\b" -Because "$parameter needs help text"
        }
    }

    It '<Name> uses SupportsShouldProcess if it can change anything' -ForEach $adScripts {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$tokens, [ref]$errors)
        $writers = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true) |
                ForEach-Object { $_.GetCommandName() } |
                Where-Object { $_ -cmatch '^(Restore|Set|Remove|New|Move|Enable|Disable|Unlock|Add|Rename|Clear|Reset)-AD[A-Z]' })
        if ($writers.Count) {
            $text = Get-Content -LiteralPath $Path -Raw
            $text | Should -Match 'SupportsShouldProcess'
            $text | Should -Match 'ShouldProcess\('
        }
    }

    It 'contains no hard-coded credentials' {
        foreach ($file in Get-ChildItem -LiteralPath $ad -Recurse -Filter '*.ps1') {
            $text = Get-Content -LiteralPath $file.FullName -Raw
            $text | Should -Not -Match '(?i)(password|pwd)\s*=\s*["''][^"''$\r\n]{4,}["'']' -Because $file.Name
            $text | Should -Not -Match '(?i)ConvertTo-SecureString\s+-String' -Because $file.Name
        }
    }
}

Describe 'Every check runs against an empty stubbed directory' {
    It '<Name> runs and returns valid verdicts' -ForEach $smokeScripts {
        $rows = @(& $Path)
        foreach ($row in $rows) {
            $status = $row.PSObject.Properties['Status']
            if ($status) { $status.Value | Should -BeIn @('OK', 'INFO', 'WARN', 'CRITICAL', 'UNKNOWN') }
        }
    }
}

Describe 'Shared helper' {
    It 'HTML-encodes values in reports' {
        $html = ConvertTo-AdHtmlReport -Title 't' -Section @(@{ Title = 's'; Rows = @([pscustomobject]@{ Status = 'WARN'; Detail = '<script>x</script>' }) })
        $html | Should -Not -Match '<script>x'
        $html | Should -Match '&lt;script&gt;'
        $html | Should -Match 'cloudekhosting.com'
    }
    It 'writes HTML and CSV when asked' {
        $rows = @(Write-AdFinding -Area 'A' -Check 'c' -Status 'OK')
        $html = Join-Path $TestDrive 'r.html'
        $csv = Join-Path $TestDrive 'r.csv'
        Export-AdReport -InputObject $rows -Title 'x' -HtmlReport $html -CsvPath $csv
        Test-Path -LiteralPath $html | Should -BeTrue
        (Import-Csv -LiteralPath $csv).Status | Should -Be 'OK'
    }
    It 'maps operating systems to support status' {
        (Get-AdOsLifecycle -OperatingSystem 'Windows Server 2012 R2 Standard').Status | Should -Be 'CRITICAL'
        (Get-AdOsLifecycle -OperatingSystem 'Windows Server 2025 Datacenter').Status | Should -Be 'OK'
        (Get-AdOsLifecycle -OperatingSystem 'Ubuntu').Status | Should -Be 'UNKNOWN'
    }
}

Describe 'Health checks' {
    It 'parses dcdiag output into verdicts' {
        Mock Invoke-AdExternalCommand {
            '   Starting test: Connectivity'
            '         ......................... DC1 passed test Connectivity'
            '   Starting test: Replications'
            '      [Replications Check,DC1] A recent replication attempt failed:'
            '         ......................... DC1 failed test Replications'
            '   Starting test: SystemLog'
            '         ......................... DC1 failed test SystemLog'
        }
        $rows = @(& "$ad/health/Invoke-AdDcDiag.ps1" -ComputerName $script:dc)
        ($rows | Where-Object Check -eq 'dcdiag Connectivity').Status | Should -Be 'OK'
        ($rows | Where-Object Check -eq 'dcdiag Replications').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -eq 'dcdiag Replications').Detail | Should -Match 'replication attempt failed'
        ($rows | Where-Object Check -eq 'dcdiag SystemLog').Status | Should -Be 'WARN'
    }
    It 'grades replication links by age of last success' {
        Mock Get-ADReplicationPartnerMetadata {
            [pscustomobject]@{ Server = 'dc1.example.test'; Partner = 'CN=NTDS Settings,CN=DC2,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=test'; Partition = 'DC=example,DC=test'; LastReplicationSuccess = (Get-Date).AddHours(-30); LastReplicationResult = 1722; ConsecutiveReplicationFailures = 12 }
            [pscustomobject]@{ Server = 'dc2.example.test'; Partner = 'CN=NTDS Settings,CN=DC1,CN=Servers,CN=HQ,CN=Sites,CN=Configuration,DC=example,DC=test'; Partition = 'DC=example,DC=test'; LastReplicationSuccess = (Get-Date).AddMinutes(-10); LastReplicationResult = 0; ConsecutiveReplicationFailures = 0 }
        }
        $rows = @(& "$ad/health/Get-AdReplicationHealth.ps1")
        $rows.Status | Should -Be @('CRITICAL', 'OK')
        $rows[0].SourcePartner | Should -Be 'DC2'
    }
    It 'flags a DC on the local CMOS clock and parses the offset' {
        Mock Invoke-AdExternalCommand { if ($ArgumentList -contains '/source') { 'Local CMOS Clock' } else { 'Tracking dc2 [10.0.0.2:123].'; '12:00:00, +00.0123456s' } }
        $rows = @(& "$ad/health/Get-AdTimeSyncHierarchy.ps1" -ComputerName $script:dc)
        $rows[0].Status | Should -Be 'CRITICAL'
        $rows[0].OffsetSeconds | Should -Be 0.0123456
    }
    It 'reports the RID pool and an unreachable FSMO holder' {
        Mock Test-AdTcpPort { $false }
        $rows = @(& "$ad/health/Get-AdFsmoRoleHolders.ps1")
        ($rows | Where-Object Check -eq 'PDC emulator').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -eq 'RID pool remaining').Status | Should -Be 'OK'
        Mock Get-ADObject { [pscustomobject]@{ rIDAvailablePool = 4611686015186162431 } }
        $low = @(& "$ad/health/Get-AdFsmoRoleHolders.ps1") | Where-Object Check -eq 'RID pool remaining'
        $low.Status | Should -Be 'CRITICAL'
        $low.Detail | Should -Match '^1053741823 of 1073741823 '
    }
}

Describe 'Security checks' {
    It 'lists Kerberoastable accounts and skips krbtgt' {
        Mock Get-ADUser {
            [pscustomobject]@{ SamAccountName = 'krbtgt' }
            [pscustomobject]@{ SamAccountName = 'svc'; Enabled = $true; PasswordLastSet = (Get-Date).AddDays(-900); 'msDS-SupportedEncryptionTypes' = 4; adminCount = 1; ServicePrincipalName = @('http/a') }
        }
        $result = @(& "$ad/security/Get-SpnServiceAccounts.ps1")
        $result.Count | Should -Be 1
        $result[0].Findings | Should -Be 'old password; AES not configured; privileged (adminCount=1)'
        $result[0].Status | Should -Be 'CRITICAL'
    }
    It 'flags a privileged AS-REP roastable account as CRITICAL' {
        Mock Get-ADUser { [pscustomobject]@{ SamAccountName = 'old'; Enabled = $true; adminCount = 1; PasswordLastSet = (Get-Date).AddDays(-1000); userAccountControl = 0x400200 } }
        (& "$ad/security/Find-AdAsRepRoastableAccounts.ps1").Status | Should -Be 'CRITICAL'
    }
    It 'finds unconstrained delegation and constrained delegation to a DC' {
        Mock Get-ADObject {
            [pscustomobject]@{ sAMAccountName = 'APP1$'; userAccountControl = 0x81000; objectClass = 'computer'; primaryGroupID = 515; 'msDS-AllowedToDelegateTo' = $null; 'msDS-AllowedToActOnBehalfOfOtherIdentity' = $null }
            [pscustomobject]@{ sAMAccountName = 'DC1$'; userAccountControl = 0x82000; objectClass = 'computer'; primaryGroupID = 516; 'msDS-AllowedToDelegateTo' = $null; 'msDS-AllowedToActOnBehalfOfOtherIdentity' = $null }
            [pscustomobject]@{ sAMAccountName = 'svcweb'; userAccountControl = 0x1000200; objectClass = 'user'; primaryGroupID = 513; 'msDS-AllowedToDelegateTo' = @('ldap/dc1.example.test'); 'msDS-AllowedToActOnBehalfOfOtherIdentity' = $null }
        }
        $rows = @(& "$ad/security/Get-AdDelegationReport.ps1")
        $rows.Count | Should -Be 2
        ($rows | Where-Object Target -eq 'APP1$').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Target -eq 'svcweb').Check | Should -Be 'Constrained delegation with protocol transition'
        ($rows | Where-Object Target -eq 'svcweb').Status | Should -Be 'CRITICAL'
    }
    It 'separates expected, sync and unexpected DCSync holders' {
        Mock Get-ADObject {
            [pscustomobject]@{ nTSecurityDescriptor = [pscustomobject]@{ Access = @(
                        New-Ace 'S-1-5-32-544' 'ExtendedRight' '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
                        New-Ace 'S-1-5-21-1-2-3-1105' 'ExtendedRight' '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
                        New-Ace 'S-1-5-21-1-2-3-1106' 'ExtendedRight' '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
                    ) } }
        }
        $rows = @(& "$ad/security/Get-AdDcSyncRights.ps1")
        ($rows | Where-Object Detail -like '*(S-1-5-32-544)').Status | Should -Be 'OK'
        ($rows | Where-Object Detail -like '*(S-1-5-21-1-2-3-1105)').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Detail -like '*(S-1-5-21-1-2-3-1106)').Status | Should -Be 'INFO'
    }
    It 'flags write access for Domain Users on AdminSDHolder' {
        Mock Get-ADObject { [pscustomobject]@{ nTSecurityDescriptor = [pscustomobject]@{ Access = @((New-Ace 'S-1-5-21-1-2-3-513' 'GenericAll'), (New-Ace 'S-1-5-11' 'ReadProperty, GenericExecute')) } } } -ParameterFilter { $Identity -like 'CN=AdminSDHolder*' }
        Mock Get-ADObject { } -ParameterFilter { $LDAPFilter }
        $rows = @(& "$ad/security/Get-AdAdminSdHolderReport.ps1")
        ($rows | Where-Object Check -eq 'AdminSDHolder ACL').Status | Should -Be 'CRITICAL'
    }
    It 'treats same-domain SID history as CRITICAL' {
        Mock Get-ADObject { [pscustomobject]@{ sAMAccountName = 'mover'; objectClass = 'user'; sIDHistory = @("S-1-5-21-1-2-3-1300", 'S-1-5-21-9-9-9-1400') } }
        (& "$ad/security/Get-AdSidHistory.ps1").Status | Should -Be @('CRITICAL', 'WARN')
    }
    It 'grades password hygiene findings' {
        Mock Get-ADUser {
            [pscustomobject]@{ SamAccountName = 'nopw'; userAccountControl = 0x220; pwdLastSet = 1; PasswordLastSet = (Get-Date); adminCount = $null }
            [pscustomobject]@{ SamAccountName = 'forever'; userAccountControl = 0x10200; pwdLastSet = 1; PasswordLastSet = (Get-Date); adminCount = $null }
            [pscustomobject]@{ SamAccountName = 'fine'; userAccountControl = 0x200; pwdLastSet = 1; PasswordLastSet = (Get-Date); adminCount = $null }
        }
        $rows = @(& "$ad/security/Get-AdPasswordHygiene.ps1")
        $rows.Account | Should -Be @('nopw', 'forever')
        $rows.Status | Should -Be @('CRITICAL', 'WARN')
    }
    It 'grades krbtgt password age' {
        Mock Get-ADUser { [pscustomobject]@{ SamAccountName = 'krbtgt'; PasswordLastSet = (Get-Date).AddDays(-1000); 'msDS-KeyVersionNumber' = 2 } }
        (& "$ad/security/Get-AdKrbtgtPasswordAge.ps1").Status | Should -Be 'CRITICAL'
    }
    It 'reports missing LAPS schema and partial coverage' {
        Mock Get-ADObject { }
        (& "$ad/security/Get-AdLapsCoverage.ps1").Status | Should -Be 'CRITICAL'
        Mock Get-ADObject { [pscustomobject]@{ lDAPDisplayName = 'msLAPS-PasswordExpirationTime' } }
        Mock Get-ADComputer {
            [pscustomobject]@{ Name = 'A'; userAccountControl = 4096; OperatingSystem = 'Windows 11'; 'msLAPS-PasswordExpirationTime' = (Get-Date).AddDays(20).ToFileTime() }
            [pscustomobject]@{ Name = 'B'; userAccountControl = 4096; OperatingSystem = 'Windows 11'; 'msLAPS-PasswordExpirationTime' = $null }
        }
        $rows = @(& "$ad/security/Get-AdLapsCoverage.ps1")
        $rows[0].Check | Should -Be 'LAPS coverage'
        $rows[0].Status | Should -Be 'WARN'
        ($rows | Where-Object Target -eq 'B').Status | Should -Be 'WARN'
    }
    It 'flags anonymous access settings' {
        Mock Get-ADGroup { [pscustomobject]@{ member = @('CN=S-1-5-7,CN=ForeignSecurityPrincipals,DC=example,DC=test') } }
        Mock Get-ADObject { [pscustomobject]@{ dSHeuristics = '0000002' } }
        Mock Get-ADUser { [pscustomobject]@{ SamAccountName = 'Guest'; Enabled = $false } }
        $rows = @(& "$ad/security/Test-AdAnonymousAccess.ps1")
        ($rows | Where-Object Target -eq 'Anonymous Logon').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -like 'Anonymous LDAP*').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -eq 'Guest account').Status | Should -Be 'OK'
    }
    It 'warns about the default machine account quota' {
        Mock Get-ADObject { [pscustomobject]@{ 'ms-DS-MachineAccountQuota' = 10 } }
        Mock Get-ADComputer { }
        (& "$ad/security/Get-AdMachineAccountQuota.ps1").Status | Should -Be 'WARN'
    }
    It 'detects an ESC1 certificate template' {
        Mock Get-ADObject { [pscustomobject]@{ certificateTemplates = @('UserSAN'); dNSHostName = 'ca1.example.test'; Name = 'CA1' } } -ParameterFilter { $SearchBase -like 'CN=Enrollment Services*' }
        Mock Get-ADObject {
            [pscustomobject]@{ name = 'UserSAN'; displayName = 'User SAN'; 'msPKI-Certificate-Name-Flag' = 1; 'msPKI-Enrollment-Flag' = 0; 'msPKI-RA-Signature' = 0
                pKIExtendedKeyUsage = @('1.3.6.1.5.5.7.3.2'); 'msPKI-Certificate-Application-Policy' = $null
                nTSecurityDescriptor = [pscustomobject]@{ Access = @(New-Ace "S-1-5-21-1-2-3-513" 'ExtendedRight' '0e10c968-78fb-11d2-90d4-00c04f79dc55') } }
        } -ParameterFilter { $SearchBase -like 'CN=Certificate Templates*' }
        $rows = @(& "$ad/security/Get-AdCsTemplateRisk.ps1")
        ($rows | Where-Object Check -like 'ESC1*').Status | Should -Be 'CRITICAL'
    }
    It 'finds a GPP cpassword without printing it' {
        $policy = New-Item -ItemType Directory -Path 'TestDrive:/SYSVOL/Policies/{11111111-2222-3333-4444-555555555555}/Machine/Preferences/Groups' -Force
        Set-Content -LiteralPath (Join-Path $policy.FullName 'Groups.xml') -Value '<Groups><User><Properties cpassword="c2VjcmV0c2VjcmV0" userName="Administrator"/></User></Groups>'
        $rows = @(& "$ad/security/Find-AdGppPasswords.ps1" -Path (Join-Path $TestDrive 'SYSVOL'))
        $rows[0].Status | Should -Be 'CRITICAL'
        ($rows | ConvertTo-Json) | Should -Not -Match 'c2VjcmV0c2VjcmV0'
    }
    It 'flags a running Print Spooler on a DC' {
        Mock Get-AdServiceState { [pscustomobject]@{ Name = 'Spooler'; State = 'Running'; StartMode = 'Auto' } }
        (& "$ad/security/Test-AdDcPrintSpooler.ps1" -ComputerName $script:dc).Status | Should -Be 'CRITICAL'
    }
    It 'grades LDAP signing and channel binding' {
        Mock Get-AdRegistryValue { 2 }
        $rows = @(& "$ad/security/Test-AdLdapSigning.ps1" -ComputerName $script:dc)
        ($rows | Where-Object Check -eq 'LDAP server signing').Status | Should -Be 'OK'
        ($rows | Where-Object Check -eq 'LDAP channel binding').Status | Should -Be 'OK'
        Mock Get-AdRegistryValue { $null }
        ($(& "$ad/security/Test-AdLdapSigning.ps1" -ComputerName $script:dc) | Where-Object Check -eq 'LDAP server signing').Status | Should -Be 'WARN'
    }
}

Describe 'Best practice and inventory' {
    It 'warns when the domain is below the 2016 functional level' {
        Mock Get-ADDomain { [pscustomobject]@{ DNSRoot = 'example.test'; DomainMode = 'Windows2012R2Domain' } }
        Mock Get-ADForest { [pscustomobject]@{ Name = 'example.test'; Domains = @('example.test'); ForestMode = 'Windows2012R2Forest' } }
        $rows = @(& "$ad/best-practice/Get-AdFunctionalLevel.ps1")
        ($rows | Where-Object Check -eq 'Domain functional level').Status | Should -Be 'WARN'
    }
    It 'grades a weak default password policy' {
        Mock Get-ADDefaultDomainPasswordPolicy { [pscustomobject]@{ MinPasswordLength = 7; ComplexityEnabled = $false; LockoutThreshold = 0; ReversibleEncryptionEnabled = $false; PasswordHistoryCount = 24; MaxPasswordAge = '42.00:00:00' } }
        $rows = @(& "$ad/best-practice/Get-AdPasswordPolicyReview.ps1")
        ($rows | Where-Object Check -eq 'Minimum password length').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -eq 'Lockout threshold').Status | Should -Be 'WARN'
    }
    It 'flags SID filtering off on an external trust' {
        Mock Get-ADObject { [pscustomobject]@{ trustPartner = 'partner.test'; trustDirection = 3; trustType = 2; trustAttributes = 0; whenChanged = Get-Date } }
        $rows = @(& "$ad/inventory/Get-AdTrustReport.ps1")
        ($rows | Where-Object Check -eq 'SID filtering').Status | Should -Be 'CRITICAL'
    }
    It 'marks an out-of-support DC as CRITICAL' {
        Mock Get-ADDomainController { [pscustomobject]@{ HostName = 'old.example.test'; Site = 'HQ'; IPv4Address = '10.0.0.9'; OperatingSystem = 'Windows Server 2012 R2 Standard'; IsGlobalCatalog = $true; IsReadOnly = $false; OperationMasterRoles = @() } }
        (& "$ad/inventory/Get-AdDomainControllerInventory.ps1").Status | Should -Be 'CRITICAL'
    }
}

Describe 'Troubleshooting' {
    It 'explains replication error 8524' {
        Mock Get-ADReplicationFailure { [pscustomobject]@{ Server = 'dc1.example.test'; Partner = 'CN=NTDS Settings,CN=DC2,CN=Servers'; LastError = 8524; FailureCount = 3; FirstFailureTime = (Get-Date).AddHours(-2) } }
        $row = & "$ad/troubleshooting/Get-AdReplicationFailureExplainer.ps1"
        $row.Meaning | Should -Match 'DNS lookup failure'
        $row.Status | Should -Be 'WARN'
        $row.Partner | Should -Be 'DC2'
    }
    It 'finds duplicate SPNs case-insensitively' {
        Mock Get-ADObject {
            [pscustomobject]@{ sAMAccountName = 'svc1'; servicePrincipalName = @('HTTP/web.example.test'); userPrincipalName = $null }
            [pscustomobject]@{ sAMAccountName = 'svc2'; servicePrincipalName = @('http/web.example.test'); userPrincipalName = $null }
        } -ParameterFilter { $LDAPFilter -like '*servicePrincipalName*' }
        Mock Get-ADObject { } -ParameterFilter { $LDAPFilter -like '*userPrincipalName*' }
        $rows = @(& "$ad/troubleshooting/Find-AdDuplicateSpn.ps1")
        $rows[0].Status | Should -Be 'CRITICAL'
        $rows[0].Detail | Should -Be 'svc1, svc2'
    }
    It 'diagnoses a locked, expired-password user' {
        Mock Get-ADUser { [pscustomobject]@{ SamAccountName = 'jdoe'; DistinguishedName = 'CN=jdoe,DC=example,DC=test'; Enabled = $true; LockedOut = $true; lockoutTime = (Get-Date).ToFileTime(); AccountExpirationDate = $null; PasswordExpired = $true; PasswordLastSet = (Get-Date).AddDays(-1000); pwdLastSet = 1; PasswordNeverExpires = $false; userAccountControl = 512; tokenGroups = @(1..10); sIDHistory = $null; badPwdCount = 3; badPasswordTime = 0; lastLogon = 0 } }
        $rows = @(& "$ad/troubleshooting/Get-AdUserDiagnostics.ps1" -Identity 'jdoe')
        ($rows | Where-Object Check -eq 'Locked out').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -eq 'Password').Status | Should -Be 'CRITICAL'
        ($rows | Where-Object Check -like 'On dc1*').Status | Should -Be 'WARN'
    }
}

Describe 'Recovery' {
    It 'flags an old krbtgt password, a single domain controller and no Recycle Bin' {
        Mock Get-ADDomainController { [pscustomobject]@{ HostName = 'dc1'; Site = 'A'; IsGlobalCatalog = $true; IsReadOnly = $false; OperatingSystem = 'Server' } }
        Mock Get-ADUser { [pscustomobject]@{ PasswordLastSet = (Get-Date).AddDays(-400) } }
        Mock Get-ADOptionalFeature { [pscustomobject]@{ EnabledScopes = @() } }
        Mock Get-ADObject { [pscustomobject]@{ tombstoneLifetime = 180 } }
        $result = & "$ad/recovery/Get-AdRecoveryReadiness.ps1"
        ($result | Where-Object Check -eq 'krbtgt password age (days)').Status | Should -Be 'WARN'
        ($result | Where-Object Check -eq 'Writable domain controllers').Status | Should -Be 'WARN'
        ($result | Where-Object Check -eq 'AD Recycle Bin enabled').Status | Should -Be 'WARN'
        ($result | Where-Object Check -eq 'Last backup of domain partition').Status | Should -Be 'CRITICAL'
    }
    It 'reports the age of the last backup' {
        Mock Get-ADObject { [pscustomobject]@{ tombstoneLifetime = 180 } }
        Mock Get-ADReplicationAttributeMetadata { [pscustomobject]@{ AttributeName = 'dSASignature'; LastOriginatingChangeTime = (Get-Date).AddDays(-10) } }
        (& "$ad/recovery/Get-AdBackupStatus.ps1" -Server 'dc1').Status | Should -Be 'WARN'
    }
    It 'flags DsrmAdminLogonBehavior 2' {
        Mock Get-AdRegistryValue { 2 }
        ($(& "$ad/recovery/Get-AdDsrmPasswordStatus.ps1" -ComputerName $script:dc) | Where-Object Check -eq 'DsrmAdminLogonBehavior').Status | Should -Be 'CRITICAL'
    }

    Context 'Restore-AdDeletedObject' {
        BeforeAll {
            Mock Get-ADObject { [pscustomobject]@{ 'msDS-LastKnownRDN' = 'jdoe'; lastKnownParent = 'OU=Staff,DC=example,DC=test'; whenChanged = (Get-Date).AddDays(-1); objectClass = @('top', 'user'); ObjectGUID = [guid]'11111111-1111-1111-1111-111111111111'; isDeleted = $true; sAMAccountName = 'jdoe' } }
        }
        It 'is a dry run by default' {
            $row = & "$ad/recovery/Restore-AdDeletedObject.ps1" -Name 'jdoe'
            $row.Action | Should -Be 'WOULD RESTORE'
            Should -Invoke Restore-ADObject -Times 0 -Exactly
        }
        It 'changes nothing with -Restore -WhatIf' {
            $row = & "$ad/recovery/Restore-AdDeletedObject.ps1" -Name 'jdoe' -Restore -WhatIf
            $row.Action | Should -Be 'SKIPPED'
            Should -Invoke Restore-ADObject -Times 0 -Exactly
        }
        It 'restores only with -Restore and confirmation' {
            $row = & "$ad/recovery/Restore-AdDeletedObject.ps1" -Name 'jdoe' -Restore -Confirm:$false
            $row.Action | Should -Be 'RESTORED'
            Should -Invoke Restore-ADObject -Times 1 -Exactly
        }
        It 'refuses when the Recycle Bin is off' {
            Mock Get-ADOptionalFeature { [pscustomobject]@{ EnabledScopes = @() } }
            (& "$ad/recovery/Restore-AdDeletedObject.ps1" -Name 'jdoe' -Restore -Confirm:$false).Action | Should -Be 'NOT RESTORABLE'
            Should -Invoke Restore-ADObject -Times 0 -Exactly
        }
    }
}

Describe 'Invoke-AdHealthCheck' {
    It 'skips scripts that need input or can change the directory' {
        $plan = @(& "$ad/Invoke-AdHealthCheck.ps1" -Area All -ListOnly)
        ($plan | Where-Object Script -eq 'Restore-AdDeletedObject').Run | Should -BeFalse
        ($plan | Where-Object Script -eq 'Get-AdUserDiagnostics').Skipped | Should -Match 'Identity'
        ($plan | Where-Object Script -eq 'Get-AdKrbtgtPasswordAge').Run | Should -BeTrue
    }
    It 'builds one HTML report and tags rows with the script name' {
        $html = Join-Path $TestDrive 'report.html'
        $rows = @(& "$ad/Invoke-AdHealthCheck.ps1" -Area Security -Include 'Get-AdKrbtgt*', 'Get-AdMachine*' -HtmlReport $html -CsvPath (Join-Path $TestDrive 'all.csv'))
        $rows.Script | Sort-Object -Unique | Should -Be @('Get-AdKrbtgtPasswordAge', 'Get-AdMachineAccountQuota')
        Get-Content -LiteralPath $html -Raw | Should -Match 'Active Directory health check'
        (Import-Csv (Join-Path $TestDrive 'all.csv'))[0].PSObject.Properties.Name[0] | Should -Be 'Script'
    }
}
