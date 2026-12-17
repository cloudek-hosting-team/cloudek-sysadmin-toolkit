<#
.SYNOPSIS
    Inventory of every Group Policy object: where it is linked, whether it is enabled, its WMI
    filter, versions and owner, with clean-up verdicts.

.DESCRIPTION
    Read-only. Works from AD (groupPolicyContainer objects and gPLink on the domain, OUs and sites)
    and SYSVOL (GPT.INI), so the GroupPolicy module is not needed.
      WARN  GPO not linked anywhere, all settings disabled, all links disabled, or AD and
            SYSVOL versions differ;
      INFO  empty GPO (version 0: never edited);
      OK    otherwise.

.PARAMETER SkipSysvol
    Do not read GPT.INI from SYSVOL (faster over slow links).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdGpoInventory.ps1 | Where-Object Status -ne 'OK' | Format-Table Name, Links, Findings

.NOTES
    Minimum rights: Domain Users (read AD and SYSVOL). Needs the ActiveDirectory module (RSAT).
    Before deleting an unlinked GPO, back it up (Backup-GPO).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$SkipSysvol,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$domain = Get-ADDomain @splat
$config = (Get-ADRootDSE @splat).configurationNamingContext

$linkTargets = @(Get-ADObject -LDAPFilter '(gPLink=*)' -Properties gPLink @splat) + @(Get-ADObject -SearchBase "CN=Sites,$config" -LDAPFilter '(&(objectClass=site)(gPLink=*))' -Properties gPLink @splat)
$links = @{}
foreach ($target in $linkTargets) {
    foreach ($match in [regex]::Matches("$(Get-AdValue $target 'gPLink')", '\[LDAP://[cC][nN]=(?<guid>\{[0-9A-Fa-f\-]{36}\})[^;]*;(?<opt>\d+)\]')) {
        $guid = $match.Groups['guid'].Value.ToUpperInvariant()
        if (-not $links.ContainsKey($guid)) { $links[$guid] = [System.Collections.Generic.List[object]]::new() }
        $links[$guid].Add([pscustomobject]@{ Target = $target.DistinguishedName; Disabled = ([int]$match.Groups['opt'].Value -band 1) -ne 0; Enforced = ([int]$match.Groups['opt'].Value -band 2) -ne 0 })
    }
}

$wmiNames = @{}
try { foreach ($filter in @(Get-ADObject -SearchBase "CN=SOM,CN=WMIPolicy,CN=System,$($domain.DistinguishedName)" -LDAPFilter '(objectClass=msWMI-Som)' -Properties 'msWMI-Name', 'msWMI-ID' @splat)) { $wmiNames["$(Get-AdValue $filter 'msWMI-ID')".ToUpperInvariant()] = "$(Get-AdValue $filter 'msWMI-Name')" } } catch { Write-Verbose 'WMI filters not readable.' }

$gpos = @(Get-ADObject -SearchBase "CN=Policies,CN=System,$($domain.DistinguishedName)" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName, flags, versionNumber, gPCWQLFilter, whenCreated, whenChanged, nTSecurityDescriptor @splat)
$results = foreach ($gpo in $gpos) {
    $guid = "$($gpo.Name)".ToUpperInvariant()
    $flags = [int](Get-AdValue $gpo 'flags')
    $version = [int](Get-AdValue $gpo 'versionNumber')
    $gpoLinks = if ($links.ContainsKey($guid)) { @($links[$guid]) } else { @() }
    $sysvolVersion = $null
    if (-not $SkipSysvol) {
        try {
            $ini = Get-Content -LiteralPath "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\$guid\GPT.INI" -ErrorAction Stop
            $line = $ini | Where-Object { $_ -match '^\s*Version\s*=\s*\d+' } | Select-Object -First 1
            if ($line) { $sysvolVersion = [int]($line -replace '^\s*Version\s*=\s*', '') }
        }
        catch { $sysvolVersion = 'missing' }
    }
    $wql = "$(Get-AdValue $gpo 'gPCWQLFilter')"
    $wmiId = if ($wql -match ';(?<id>\{[0-9A-Fa-f\-]{36}\});') { $Matches['id'].ToUpperInvariant() } else { '' }
    $findings = @()
    if ($gpoLinks.Count -eq 0) { $findings += 'not linked' }
    elseif (@($gpoLinks | Where-Object { -not $_.Disabled }).Count -eq 0) { $findings += 'all links disabled' }
    if ($flags -eq 3) { $findings += 'all settings disabled' }
    if ($null -ne $sysvolVersion -and "$sysvolVersion" -ne "$version") { $findings += "AD version $version, SYSVOL $sysvolVersion" }
    $status = if ($findings.Count) { 'WARN' } elseif ($version -eq 0) { 'INFO' } else { 'OK' }
    $owner = ''
    $descriptor = Get-AdValue $gpo 'nTSecurityDescriptor'
    if ($descriptor -and (Get-AdValue $descriptor 'Owner')) { $owner = "$(Get-AdValue $descriptor 'Owner')" }
    [pscustomobject]@{
        Name         = "$(Get-AdValue $gpo 'displayName')"
        Guid         = $guid
        Links        = (@($gpoLinks | ForEach-Object { "{0}{1}{2}" -f $_.Target, $(if ($_.Enforced) { ' [enforced]' } else { '' }), $(if ($_.Disabled) { ' [disabled]' } else { '' }) }) -join '; ')
        Settings     = switch ($flags) { 0 { 'all enabled' } 1 { 'user disabled' } 2 { 'computer disabled' } 3 { 'all disabled' } default { "$flags" } }
        WmiFilter    = $(if ($wmiId -and $wmiNames.ContainsKey($wmiId)) { $wmiNames[$wmiId] } else { $wmiId })
        AdVersion    = $version
        SysvolVersion = $sysvolVersion
        Owner        = $owner
        Modified     = Get-AdValue $gpo 'whenChanged'
        Status       = $status
        Findings     = $(if ($version -eq 0 -and -not $findings.Count) { 'empty (never edited)' } else { $findings -join '; ' })
        Fix          = $(if ($status -eq 'WARN') { 'Back up and remove unused GPOs; for version mismatches check SYSVOL (DFSR) replication.' } else { '' })
    }
}

Export-AdReport -InputObject $results -Title 'Group Policy inventory' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
