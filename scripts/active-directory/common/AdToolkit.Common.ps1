<#
.SYNOPSIS
    Shared helpers for the Active Directory scripts in this toolkit.

.DESCRIPTION
    Dot-sourced by every script under scripts/active-directory. It defines the verdict object
    (OK / INFO / WARN / CRITICAL / UNKNOWN), the HTML and CSV writers, and thin wrappers around
    remote reads (registry, services, event logs, TCP ports, external tools) so that behaviour
    tests can replace them. Loading this file reads nothing and changes nothing.

.NOTES
    Not meant to be run on its own. Keep it next to the scripts: they load it with
    . (Join-Path $PSScriptRoot '..' 'common' 'AdToolkit.Common.ps1')
    Project: https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit
#>

Set-StrictMode -Version Latest

# userAccountControl flags (MS-ADTS 2.2.16).
$script:AdUac = @{
    AccountDisable            = 0x0002
    PasswordNotRequired       = 0x0020
    EncryptedTextPwdAllowed   = 0x0080
    WorkstationTrustAccount   = 0x1000
    ServerTrustAccount        = 0x2000
    DontExpirePassword        = 0x10000
    SmartcardRequired         = 0x40000
    TrustedForDelegation      = 0x80000
    NotDelegated              = 0x100000
    UseDesKeyOnly             = 0x200000
    DontRequirePreauth        = 0x400000
    TrustedToAuthForDelegation = 0x1000000
    PartialSecretsAccount     = 0x4000000
}

# Well-known SIDs used by several checks.
$script:AdWellKnownSid = @{
    Everyone            = 'S-1-1-0'
    Anonymous           = 'S-1-5-7'
    AuthenticatedUsers  = 'S-1-5-11'
    EnterpriseDCs       = 'S-1-5-9'
    LocalSystem         = 'S-1-5-18'
    Administrators      = 'S-1-5-32-544'
    Users               = 'S-1-5-32-545'
    PreWindows2000      = 'S-1-5-32-554'
}

$script:AdStatusRank = @{ CRITICAL = 0; WARN = 1; UNKNOWN = 2; INFO = 3; OK = 4 }

function Write-AdFinding {
    <#
    .SYNOPSIS
        Emits one verdict object. Status is OK, INFO, WARN, CRITICAL or UNKNOWN.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][string]$Area,
        [Parameter(Mandatory)][string]$Check,
        [AllowEmptyString()][string]$Target = '',
        [Parameter(Mandatory)][ValidateSet('OK', 'INFO', 'WARN', 'CRITICAL', 'UNKNOWN')][string]$Status,
        [AllowEmptyString()][string]$Detail = '',
        [AllowEmptyString()][string]$Fix = ''
    )
    [pscustomobject]@{
        PSTypeName = 'Cloudek.AdFinding'
        Area       = $Area
        Check      = $Check
        Target     = $Target
        Status     = $Status
        Detail     = $Detail
        Fix        = $Fix
    }
}

function Get-AdValue {
    <#
    .SYNOPSIS
        Returns a property value, or $null when the object does not carry it (safe under strict mode).
    #>
    [CmdletBinding()]
    param(
        [AllowNull()]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    if ($null -eq $InputObject) { return $null }
    if ($InputObject -is [System.Collections.IDictionary]) {
        if ($InputObject.Contains($Name)) { return $InputObject[$Name] }
        return $null
    }
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function ConvertFrom-AdFileTime {
    <#
    .SYNOPSIS
        Converts an AD FILETIME (lastLogonTimestamp, pwdLastSet, accountExpires) to a date, or $null for never.
    #>
    [CmdletBinding()]
    [OutputType([datetime])]
    param([AllowNull()]$Value)
    if ($null -eq $Value) { return $null }
    if ($Value -is [datetime]) { return $Value }
    $number = [int64]$Value
    if ($number -le 0 -or $number -ge [int64]::MaxValue) { return $null }
    return [datetime]::FromFileTimeUtc($number).ToLocalTime()
}

function Get-AdDaysSince {
    <#
    .SYNOPSIS
        Whole days between a date and now, or $null when the date is empty.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param([AllowNull()]$Date)
    $when = ConvertFrom-AdFileTime $Date
    if ($null -eq $when) { return $null }
    return [int][math]::Floor(((Get-Date) - $when).TotalDays)
}

function Test-AdUacFlag {
    <#
    .SYNOPSIS
        True when a userAccountControl value has the named flag set.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [AllowNull()]$UserAccountControl,
        [Parameter(Mandatory)][string]$Flag
    )
    if ($null -eq $UserAccountControl) { return $false }
    return (([int64]$UserAccountControl -band [int64]$script:AdUac[$Flag]) -ne 0)
}

function Get-AdServerSplat {
    <#
    .SYNOPSIS
        Returns @{ Server = ... } when a server was given, otherwise an empty hashtable for splatting.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([AllowEmptyString()][AllowNull()][string]$Server)
    $splat = @{}
    if ($Server) { $splat.Server = $Server }
    return $splat
}

function Get-AdDomainControllerName {
    <#
    .SYNOPSIS
        Host names of the domain controllers to check: the ones given, or every DC in the domain.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [string[]]$ComputerName,
        [AllowEmptyString()][AllowNull()][string]$Server
    )
    if ($ComputerName) { return @($ComputerName) }
    $splat = Get-AdServerSplat -Server $Server
    return @(Get-ADDomainController -Filter * @splat | ForEach-Object { $_.HostName } | Sort-Object)
}

function Get-AdRegistryValue {
    <#
    .SYNOPSIS
        Reads one DWORD or string value from HKLM on a remote computer over CIM (StdRegProv). Returns
        $null when the value is not set and throws when the computer cannot be read.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string]$Key,
        [Parameter(Mandatory)][string]$Name,
        [ValidateSet('DWord', 'String')][string]$Type = 'DWord'
    )
    $arguments = @{ hDefKey = [uint32]2147483650; sSubKeyName = $Key; sValueName = $Name }
    $method = if ($Type -eq 'DWord') { 'GetDWORDValue' } else { 'GetStringValue' }
    $result = Invoke-CimMethod -ComputerName $ComputerName -Namespace 'root/default' -ClassName 'StdRegProv' -MethodName $method -Arguments $arguments -ErrorAction Stop
    if ($result.ReturnValue -ne 0) { return $null }
    if ($Type -eq 'DWord') { return $result.uValue }
    return $result.sValue
}

function Get-AdServiceState {
    <#
    .SYNOPSIS
        Returns Win32_Service rows (Name, State, StartMode) for the named services on a computer.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][string[]]$Name
    )
    $filter = ($Name | ForEach-Object { "Name='$_'" }) -join ' OR '
    @(Get-CimInstance -ClassName Win32_Service -ComputerName $ComputerName -Filter $filter -ErrorAction Stop)
}

function Get-AdWinEvent {
    <#
    .SYNOPSIS
        Get-WinEvent that returns nothing (instead of an error) when no event matches.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][hashtable]$FilterHashtable,
        [int]$MaxEvents = 500
    )
    try {
        @(Get-WinEvent -ComputerName $ComputerName -FilterHashtable $FilterHashtable -MaxEvents $MaxEvents -ErrorAction Stop)
    }
    catch {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*' -or $_.Exception.Message -like '*No events were found*') { return @() }
        throw
    }
}

function Get-AdEventData {
    <#
    .SYNOPSIS
        Turns an event's XML EventData into a hashtable of Name = value.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param([Parameter(Mandatory)]$EventRecord)
    $data = @{}
    $xml = [xml]$EventRecord.ToXml()
    foreach ($node in @($xml.Event.EventData.Data)) {
        if ($node -and $node.Attributes['Name']) { $data[$node.Attributes['Name'].Value] = $node.InnerText }
    }
    return $data
}

function Invoke-AdExternalCommand {
    <#
    .SYNOPSIS
        Runs a read-only Windows tool (dcdiag, repadmin, w32tm, nltest, dfsrmig) and returns its output lines.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param(
        [Parameter(Mandatory)][ValidateSet('dcdiag.exe', 'repadmin.exe', 'w32tm.exe', 'nltest.exe', 'dfsrmig.exe')][string]$FilePath,
        [string[]]$ArgumentList = @()
    )
    if (-not (Get-Command -Name $FilePath -CommandType Application -ErrorAction SilentlyContinue)) {
        throw "$FilePath was not found. Install the AD DS management tools (RSAT) or run on a domain controller."
    }
    $output = & $FilePath @ArgumentList 2>&1
    @($output | ForEach-Object { "$_" })
}

function Test-AdTcpPort {
    <#
    .SYNOPSIS
        True when a TCP connection to ComputerName:Port opens within the timeout.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][string]$ComputerName,
        [Parameter(Mandatory)][int]$Port,
        [int]$TimeoutMilliseconds = 2000
    )
    $client = [System.Net.Sockets.TcpClient]::new()
    try {
        $task = $client.ConnectAsync($ComputerName, $Port)
        return ($task.Wait($TimeoutMilliseconds) -and $client.Connected)
    }
    catch { return $false }
    finally { $client.Dispose() }
}

function Resolve-AdDnsRecord {
    <#
    .SYNOPSIS
        Resolve-DnsName that returns nothing (instead of an error) for a name that does not exist.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][string]$Type,
        [string]$DnsServer
    )
    $splat = @{ Name = $Name; Type = $Type; DnsOnly = $true; ErrorAction = 'Stop' }
    if ($DnsServer) { $splat.Server = $DnsServer }
    try { @(Resolve-DnsName @splat) }
    catch {
        if ($_.Exception.Message -match 'does not exist|DNS name does not exist|No records') { return @() }
        throw
    }
}

function Get-AdOsLifecycle {
    <#
    .SYNOPSIS
        Matches an operatingSystem string to Microsoft's end of extended support date.
    .NOTES
        Dates from https://learn.microsoft.com/lifecycle/ - confirm before making decisions.
    #>
    [CmdletBinding()]
    param([AllowNull()][AllowEmptyString()][string]$OperatingSystem)
    $table = @(
        @{ Match = 'Windows Server 2025';    Name = 'Windows Server 2025';    End = [datetime]'2034-11-14' }
        @{ Match = 'Windows Server 2022';    Name = 'Windows Server 2022';    End = [datetime]'2031-10-14' }
        @{ Match = 'Windows Server 2019';    Name = 'Windows Server 2019';    End = [datetime]'2029-01-09' }
        @{ Match = 'Windows Server 2016';    Name = 'Windows Server 2016';    End = [datetime]'2027-01-12' }
        @{ Match = 'Windows Server 2012 R2'; Name = 'Windows Server 2012 R2'; End = [datetime]'2023-10-10' }
        @{ Match = 'Windows Server 2012';    Name = 'Windows Server 2012';    End = [datetime]'2023-10-10' }
        @{ Match = 'Windows Server 2008';    Name = 'Windows Server 2008';    End = [datetime]'2020-01-14' }
        @{ Match = 'Windows Server 2003';    Name = 'Windows Server 2003';    End = [datetime]'2015-07-14' }
        @{ Match = 'Windows 11';             Name = 'Windows 11';             End = $null }
        @{ Match = 'Windows 10';             Name = 'Windows 10';             End = [datetime]'2025-10-14' }
        @{ Match = 'Windows 8.1';            Name = 'Windows 8.1';            End = [datetime]'2023-01-10' }
        @{ Match = 'Windows 7';              Name = 'Windows 7';              End = [datetime]'2020-01-14' }
        @{ Match = 'Windows XP';             Name = 'Windows XP';             End = [datetime]'2014-04-08' }
    )
    $entry = $null
    if ($OperatingSystem) { $entry = $table | Where-Object { $OperatingSystem -like "*$($_.Match)*" } | Select-Object -First 1 }
    if (-not $entry) {
        return [pscustomobject]@{ Product = $OperatingSystem; SupportEnds = $null; DaysLeft = $null; Status = 'UNKNOWN' }
    }
    if ($null -eq $entry.End) {
        return [pscustomobject]@{ Product = $entry.Name; SupportEnds = $null; DaysLeft = $null; Status = 'INFO' }
    }
    $days = [int]($entry.End - (Get-Date).Date).TotalDays
    $status = if ($days -lt 0) { 'CRITICAL' } elseif ($days -le 365) { 'WARN' } else { 'OK' }
    [pscustomobject]@{ Product = $entry.Name; SupportEnds = $entry.End.ToString('yyyy-MM-dd'); DaysLeft = $days; Status = $status }
}

function Get-AdSidName {
    <#
    .SYNOPSIS
        Translates a SID (or an IdentityReference) to DOMAIN\name, or returns the SID text when it cannot.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Identity)
    try {
        if ($Identity -is [System.Security.Principal.IdentityReference]) {
            return $Identity.Translate([System.Security.Principal.NTAccount]).Value
        }
        $sid = [System.Security.Principal.SecurityIdentifier]::new("$Identity")
        return $sid.Translate([System.Security.Principal.NTAccount]).Value
    }
    catch { return "$Identity" }
}

function Get-AdSidText {
    <#
    .SYNOPSIS
        Returns the SID string for an IdentityReference (NTAccount or SID), or the input text when it cannot.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)]$Identity)
    try {
        if ($Identity -is [System.Security.Principal.SecurityIdentifier]) { return $Identity.Value }
        if ($Identity -is [System.Security.Principal.NTAccount]) {
            return $Identity.Translate([System.Security.Principal.SecurityIdentifier]).Value
        }
        if ("$Identity" -match '^S-1-') { return "$Identity" }
        return ([System.Security.Principal.NTAccount]::new("$Identity")).Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch { return "$Identity" }
}

function ConvertTo-AdHtmlReport {
    <#
    .SYNOPSIS
        Builds one self-contained HTML page from one or more result sets.
    .PARAMETER Section
        Hashtables with Title, Rows and optionally Error.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$Title,
        [Parameter(Mandatory)][object[]]$Section,
        [string]$Subtitle = ''
    )
    $enc = { param($text) [System.Net.WebUtility]::HtmlEncode("$text") }
    $counts = @{ CRITICAL = 0; WARN = 0; UNKNOWN = 0; INFO = 0; OK = 0 }
    foreach ($part in $Section) {
        foreach ($row in @($part.Rows)) {
            $status = "$(Get-AdValue $row 'Status')"
            if ($counts.ContainsKey($status)) { $counts[$status]++ }
        }
    }
    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">')
    [void]$sb.AppendLine("<title>$(& $enc $Title)</title><style>")
    [void]$sb.AppendLine('body{font-family:Segoe UI,Arial,sans-serif;margin:0;background:#f5f7fa;color:#1d2733}header{background:#102a43;color:#fff;padding:24px 32px}header h1{margin:0;font-size:24px}header p{margin:6px 0 0;color:#bcccdc}main{padding:24px 32px}.chips{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:24px}.chip{background:#fff;border-radius:8px;padding:12px 18px;box-shadow:0 1px 3px rgba(0,0,0,.08);min-width:110px}.chip b{display:block;font-size:26px}section{background:#fff;border-radius:8px;box-shadow:0 1px 3px rgba(0,0,0,.08);margin-bottom:20px;padding:16px 20px;overflow-x:auto}section h2{font-size:17px;margin:0 0 10px}table{border-collapse:collapse;width:100%;font-size:13px}th{text-align:left;background:#eef2f7;padding:6px 8px;position:sticky;top:0}td{border-top:1px solid #e4e8ee;padding:6px 8px;vertical-align:top;word-break:break-word}.s{font-weight:600;border-radius:4px;padding:2px 8px;white-space:nowrap}.CRITICAL{background:#fde2e1;color:#a61b1b}.WARN{background:#fff1cc;color:#8a5a00}.OK{background:#dff5e3;color:#1e6b34}.INFO{background:#e3eefc;color:#1f4f8f}.UNKNOWN{background:#ececec;color:#444}.err{color:#a61b1b}footer{padding:16px 32px 32px;color:#627d98;font-size:12px}a{color:#1f4f8f}')
    [void]$sb.AppendLine('</style></head><body><header>')
    [void]$sb.AppendLine("<h1>$(& $enc $Title)</h1><p>Generated $(& $enc (Get-Date -Format 'yyyy-MM-dd HH:mm')) on $(& $enc ([System.Environment]::MachineName)) $(& $enc $Subtitle)</p></header><main><div class=""chips"">")
    foreach ($name in 'CRITICAL', 'WARN', 'UNKNOWN', 'INFO', 'OK') {
        [void]$sb.AppendLine("<div class=""chip""><b class=""$name"" style=""background:none"">$($counts[$name])</b>$name</div>")
    }
    [void]$sb.AppendLine('</div>')
    foreach ($part in $Section) {
        $rows = @($part.Rows | Where-Object { $null -ne $_ })
        [void]$sb.AppendLine("<section><h2>$(& $enc $part.Title) <small>($($rows.Count) rows)</small></h2>")
        $errorText = Get-AdValue $part 'Error'
        if ($errorText) { [void]$sb.AppendLine("<p class=""err"">Could not run: $(& $enc $errorText)</p>") }
        if ($rows.Count -gt 0) {
            $columns = [System.Collections.Generic.List[string]]::new()
            foreach ($row in $rows) {
                foreach ($property in $row.PSObject.Properties) {
                    if (-not $columns.Contains($property.Name)) { $columns.Add($property.Name) }
                }
            }
            if ($columns.Contains('Status')) {
                $rows = @($rows | Sort-Object { $rank = $script:AdStatusRank["$(Get-AdValue $_ 'Status')"]; if ($null -eq $rank) { 5 } else { $rank } })
            }
            [void]$sb.Append('<table><thead><tr>')
            foreach ($column in $columns) { [void]$sb.Append("<th>$(& $enc $column)</th>") }
            [void]$sb.AppendLine('</tr></thead><tbody>')
            foreach ($row in $rows) {
                [void]$sb.Append('<tr>')
                foreach ($column in $columns) {
                    $value = Get-AdValue $row $column
                    if ($value -is [System.Collections.IEnumerable] -and $value -isnot [string]) { $value = @($value) -join '; ' }
                    if ($column -eq 'Status' -and $script:AdStatusRank.ContainsKey("$value")) {
                        [void]$sb.Append("<td><span class=""s $value"">$value</span></td>")
                    }
                    else { [void]$sb.Append("<td>$(& $enc $value)</td>") }
                }
                [void]$sb.AppendLine('</tr>')
            }
            [void]$sb.AppendLine('</tbody></table>')
        }
        elseif (-not $errorText) { [void]$sb.AppendLine('<p>No rows.</p>') }
        [void]$sb.AppendLine('</section>')
    }
    [void]$sb.AppendLine('</main><footer>Read-only report from the <a href="https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit">Cloudek Hosting sysadmin toolkit</a>. It may name servers and accounts: keep it private. Need help fixing what it found? <a href="https://www.cloudekhosting.com">cloudekhosting.com</a></footer></body></html>')
    return $sb.ToString()
}

function Export-AdReport {
    <#
    .SYNOPSIS
        Writes results to CSV and/or HTML when the caller asked for it.
    #>
    [CmdletBinding()]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$InputObject,
        [Parameter(Mandatory)][string]$Title,
        [AllowEmptyString()][AllowNull()][string]$HtmlReport,
        [AllowEmptyString()][AllowNull()][string]$CsvPath
    )
    $rows = @($InputObject | Where-Object { $null -ne $_ })
    if ($CsvPath) {
        $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
        Write-Verbose "CSV written to $CsvPath"
    }
    if ($HtmlReport) {
        $html = ConvertTo-AdHtmlReport -Title $Title -Section @(@{ Title = $Title; Rows = $rows })
        Set-Content -LiteralPath $HtmlReport -Value $html -Encoding UTF8 -ErrorAction Stop
        Write-Verbose "HTML report written to $HtmlReport"
    }
}

function Get-AdAccessRule {
    <#
    .SYNOPSIS
        Returns the access control entries of an AD object as plain objects (Sid, Principal, Rights,
        Type, ObjectType, InheritedObjectType, IsInherited).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Identity,
        [hashtable]$ServerSplat = @{}
    )
    $object = Get-ADObject -Identity $Identity -Properties nTSecurityDescriptor @ServerSplat
    $descriptor = Get-AdValue $object 'nTSecurityDescriptor'
    ConvertTo-AdAccessRule -Descriptor $descriptor
}

function ConvertTo-AdAccessRule {
    <#
    .SYNOPSIS
        Normalises the Access list of a security descriptor into plain objects.
    #>
    [CmdletBinding()]
    param([AllowNull()]$Descriptor)
    if ($null -eq $Descriptor) { return }
    $empty = '00000000-0000-0000-0000-000000000000'
    foreach ($rule in @(Get-AdValue $Descriptor 'Access')) {
        if ($null -eq $rule) { continue }
        $identity = Get-AdValue $rule 'IdentityReference'
        $objectType = "$(Get-AdValue $rule 'ObjectType')"
        $inheritedType = "$(Get-AdValue $rule 'InheritedObjectType')"
        [pscustomobject]@{
            Sid                 = Get-AdSidText $identity
            Principal           = Get-AdSidName $identity
            Rights              = "$(Get-AdValue $rule 'ActiveDirectoryRights')"
            Type                = "$(Get-AdValue $rule 'AccessControlType')"
            ObjectType          = $(if ($objectType) { $objectType.ToLowerInvariant() } else { $empty })
            InheritedObjectType = $(if ($inheritedType) { $inheritedType.ToLowerInvariant() } else { $empty })
            IsInherited         = [bool](Get-AdValue $rule 'IsInherited')
        }
    }
}

function Test-AdBroadSid {
    <#
    .SYNOPSIS
        True for principals that contain (nearly) every user or computer: Everyone, Anonymous,
        Authenticated Users, BUILTIN\Users, Domain Users, Domain Computers.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Sid)
    if ($Sid -in 'S-1-1-0', 'S-1-5-7', 'S-1-5-11', 'S-1-5-32-545') { return $true }
    return ($Sid -match '^S-1-5-21-\d+-\d+-\d+-(513|515)$')
}

function Test-AdAdminSid {
    <#
    .SYNOPSIS
        True for principals that are expected to hold powerful rights: SYSTEM, Administrators,
        Enterprise Domain Controllers, SELF, CREATOR OWNER, Domain Admins, Enterprise Admins,
        Schema Admins, Domain Controllers, (Enterprise) Read-only DCs, (Enterprise) Key Admins.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Sid)
    if ($Sid -in 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-9', 'S-1-5-10', 'S-1-3-0') { return $true }
    return ($Sid -match '^S-1-5-21-\d+-\d+-\d+-(500|512|516|518|519|498|521|526|527)$')
}

function Get-AdRiskyRight {
    <#
    .SYNOPSIS
        Lists the rights in an allow ACE that give control of the object: GenericAll, GenericWrite,
        WriteDacl, WriteOwner, WriteProperty on all properties, all extended rights.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)]$Rule)
    if ($Rule.Type -ne 'Allow') { return @() }
    $rights = @("$($Rule.Rights)" -split ',\s*')
    $allProperties = $Rule.ObjectType -eq '00000000-0000-0000-0000-000000000000'
    $risky = @()
    foreach ($name in 'GenericAll', 'GenericWrite', 'WriteDacl', 'WriteOwner') {
        if ($rights -contains $name) { $risky += $name }
    }
    if ($allProperties -and $rights -contains 'WriteProperty' -and $risky -notcontains 'GenericAll' -and $risky -notcontains 'GenericWrite') { $risky += 'WriteProperty (all)' }
    if ($allProperties -and $rights -contains 'ExtendedRight' -and $risky -notcontains 'GenericAll') { $risky += 'AllExtendedRights' }
    return $risky
}

function Get-AdProtectedGroupSid {
    <#
    .SYNOPSIS
        SIDs of the groups protected by AdminSDHolder (SDProp) for a domain SID.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][string]$DomainSid, [string]$RootDomainSid)
    if (-not $RootDomainSid) { $RootDomainSid = $DomainSid }
    @(
        'S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551', 'S-1-5-32-552',
        "$DomainSid-512", "$DomainSid-516", "$DomainSid-521", "$DomainSid-526",
        "$RootDomainSid-518", "$RootDomainSid-519", "$RootDomainSid-527"
    )
}

function Get-AdParentDn {
    <#
    .SYNOPSIS
        Returns the parent of a distinguished name, respecting escaped commas.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$DistinguishedName)
    if ($DistinguishedName -match '^(?:[^,\\]|\\.)+,(?<parent>.+)$') { return $Matches['parent'] }
    return ''
}
