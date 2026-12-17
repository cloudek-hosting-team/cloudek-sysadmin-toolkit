<#
.SYNOPSIS
    One-page summary of the domain: levels, schema version, object counts, DCs, sites, trusts,
    GPOs and Recycle Bin.

.DESCRIPTION
    Read-only. Useful at the top of a health report or as a quick "what are we dealing with"
    snapshot when you take over an environment. All rows are INFO.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDomainSummary.ps1 | Format-Table Check, Detail

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$forest = Get-ADForest @splat
$domain = Get-ADDomain @splat
$rootDse = Get-ADRootDSE @splat
$area = 'Inventory'
$target = $domain.DNSRoot

$results = [System.Collections.Generic.List[object]]::new()
function Add-Fact([string]$Check, $Detail) { $results.Add((Write-AdFinding -Area $area -Check $Check -Target $target -Status 'INFO' -Detail "$Detail")) }

Add-Fact 'Forest' "$($forest.Name) ($($forest.ForestMode))"
Add-Fact 'Domain' "$($domain.DNSRoot) / $($domain.NetBIOSName) ($($domain.DomainMode))"
Add-Fact 'Domains in forest' (@($forest.Domains) -join ', ')
try { Add-Fact 'Schema version' (Get-ADObject -Identity $rootDse.schemaNamingContext -Properties objectVersion @splat).objectVersion } catch { Add-Fact 'Schema version' 'not readable' }

$users = @(Get-ADUser -Filter * -Properties Enabled @splat)
Add-Fact 'Users' ("{0} ({1} enabled)" -f $users.Count, @($users | Where-Object { Get-AdValue $_ 'Enabled' }).Count)
$computers = @(Get-ADComputer -Filter * -Properties Enabled, OperatingSystem @splat)
Add-Fact 'Computers' ("{0} ({1} enabled, {2} servers)" -f $computers.Count, @($computers | Where-Object { Get-AdValue $_ 'Enabled' }).Count, @($computers | Where-Object { "$(Get-AdValue $_ 'OperatingSystem')" -like '*Server*' }).Count)
$groups = @(Get-ADGroup -Filter * @splat)
Add-Fact 'Groups' ("{0} ({1} security)" -f $groups.Count, @($groups | Where-Object { "$(Get-AdValue $_ 'GroupCategory')" -eq 'Security' }).Count)
Add-Fact 'Organizational units' @(Get-ADOrganizationalUnit -Filter * @splat).Count
$dcs = @(Get-ADDomainController -Filter * @splat)
Add-Fact 'Domain controllers' ("{0} ({1} GC, {2} read-only)" -f $dcs.Count, @($dcs | Where-Object { $_.IsGlobalCatalog }).Count, @($dcs | Where-Object { $_.IsReadOnly }).Count)
Add-Fact 'Sites' @($forest.Sites).Count
Add-Fact 'Trusts' @(Get-ADObject -LDAPFilter '(objectClass=trustedDomain)' @splat).Count
Add-Fact 'Group Policy objects' @(Get-ADObject -SearchBase "CN=Policies,CN=System,$($domain.DistinguishedName)" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' @splat).Count
try { Add-Fact 'AD Recycle Bin' (@((Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' @splat).EnabledScopes).Count -gt 0) } catch { Add-Fact 'AD Recycle Bin' 'unknown' }
Add-Fact 'FSMO' ("Schema {0}; Naming {1}; PDC {2}; RID {3}; Infrastructure {4}" -f $forest.SchemaMaster, $forest.DomainNamingMaster, $domain.PDCEmulator, $domain.RIDMaster, $domain.InfrastructureMaster)

Export-AdReport -InputObject $results -Title "Domain summary: $target" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
