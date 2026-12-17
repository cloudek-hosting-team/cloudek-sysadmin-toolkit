<#
.SYNOPSIS
    Shows the OU tree with object counts, linked GPOs, blocked inheritance and accidental-deletion
    protection.

.DESCRIPTION
    Read-only. One row per OU, ordered as a tree and indented by depth. Counts are direct children
    (users, computers, groups). Verdicts:
      WARN  OU not protected from accidental deletion;
      INFO  inheritance blocked (gPOptions = 1): GPOs linked higher up do not apply unless enforced;
      OK    otherwise.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdOuTree.ps1 | Format-Table Tree, Users, Computers, Groups, Gpos, Status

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
$domainDn = (Get-ADDomain @splat).DistinguishedName
$ous = @(Get-ADOrganizationalUnit -Filter * -Properties gPLink, gPOptions, ProtectedFromAccidentalDeletion, Description @splat)

$counts = @{}
foreach ($object in @(Get-ADObject -LDAPFilter '(|(objectClass=user)(objectClass=group))' -Properties objectClass @splat)) {
    $parent = Get-AdParentDn -DistinguishedName $object.DistinguishedName
    if (-not $counts.ContainsKey($parent)) { $counts[$parent] = @{ user = 0; computer = 0; group = 0 } }
    $class = "$(@($object.objectClass)[-1])"
    if ($counts[$parent].ContainsKey($class)) { $counts[$parent][$class]++ }
}

$results = foreach ($ou in ($ous | Sort-Object { $parts = ($_.DistinguishedName -replace ",$([regex]::Escape($domainDn))$", '') -split '(?<!\\),'; [array]::Reverse($parts); $parts -join '/' })) {
    $relative = $ou.DistinguishedName -replace ",$([regex]::Escape($domainDn))$", ''
    $depth = @($relative -split '(?<!\\),').Count - 1
    $c = if ($counts.ContainsKey($ou.DistinguishedName)) { $counts[$ou.DistinguishedName] } else { @{ user = 0; computer = 0; group = 0 } }
    $gpoCount = [regex]::Matches("$(Get-AdValue $ou 'gPLink')", '\[LDAP://').Count
    $blocked = [int](Get-AdValue $ou 'gPOptions') -eq 1
    $protected = [bool](Get-AdValue $ou 'ProtectedFromAccidentalDeletion')
    [pscustomobject]@{
        Tree              = ('  ' * $depth) + $ou.Name
        Users             = $c.user
        Computers         = $c.computer
        Groups            = $c.group
        Gpos              = $gpoCount
        BlockInheritance  = $blocked
        Protected         = $protected
        DistinguishedName = $ou.DistinguishedName
        Status            = $(if (-not $protected) { 'WARN' } elseif ($blocked) { 'INFO' } else { 'OK' })
        Fix               = $(if (-not $protected) { 'Set-ADOrganizationalUnit -ProtectedFromAccidentalDeletion $true' } elseif ($blocked) { 'Check that blocking inheritance is intended.' } else { '' })
    }
}

Export-AdReport -InputObject $results -Title 'OU tree' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
