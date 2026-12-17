<#
.SYNOPSIS
    Finds empty groups, deep or circular group nesting, and groups that contain everyone.

.DESCRIPTION
    Read-only. Verdicts:
      WARN  circular nesting (A in B in A): breaks tools and hides effective membership;
      WARN  nesting deeper than -MaxDepth levels;
      WARN  a group that contains Everyone, Authenticated Users or Domain Users / Computers:
            anything granted to it is granted to (nearly) everybody;
      INFO  empty groups (no members and not anyone's primary group), excluding built-in and
            critical system groups. Candidates for clean-up.

.PARAMETER MaxDepth
    Nesting depth that counts as too deep. Default 5.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdGroupHygiene.ps1 | Group-Object Check

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(2, 50)]
    [int]$MaxDepth = 5,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$area = 'Best practice'
$groups = @(Get-ADGroup -Filter * -Properties member, memberOf, isCriticalSystemObject, objectSid @splat)
$byDn = @{}
foreach ($group in $groups) { $byDn[$group.DistinguishedName] = $group }
$primaryRids = @{}
try { foreach ($id in @(Get-ADObject -LDAPFilter '(primaryGroupID=*)' -Properties primaryGroupID @splat | ForEach-Object { "$(Get-AdValue $_ 'primaryGroupID')" } | Sort-Object -Unique)) { $primaryRids[$id] = $true } } catch { Write-Verbose 'primaryGroupID not readable.' }

$results = [System.Collections.Generic.List[object]]::new()
$depthCache = @{}
$reportedCycles = [System.Collections.Generic.HashSet[string]]::new()

function Get-NestingDepth([string]$Dn, [string[]]$Path) {
    if ($Path -contains $Dn) {
        $cycle = (@($Path[([array]::IndexOf($Path, $Dn))..($Path.Count - 1)]) | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ' > '
        if ($reportedCycles.Add(($cycle -split ' > ' | Sort-Object) -join '|')) {
            $results.Add((Write-AdFinding -Area $area -Check 'Circular nesting' -Target $cycle -Status 'WARN' -Detail 'Groups are members of each other.' -Fix 'Remove one membership to break the loop.'))
        }
        return 0
    }
    if ($depthCache.ContainsKey($Dn)) { return $depthCache[$Dn] }
    $max = 0
    foreach ($parent in @(Get-AdValue $byDn[$Dn] 'memberOf')) {
        if (-not $byDn.ContainsKey("$parent")) { continue }
        $depth = 1 + (Get-NestingDepth -Dn "$parent" -Path (@($Path) + $Dn))
        if ($depth -gt $max) { $max = $depth }
    }
    $depthCache[$Dn] = $max
    return $max
}

foreach ($group in $groups) {
    $members = @(Get-AdValue $group 'member')
    $rid = ("$(Get-AdValue $group 'objectSid')" -split '-')[-1]
    $builtin = "$(Get-AdValue $group 'objectSid')" -like 'S-1-5-32-*' -or (Get-AdValue $group 'isCriticalSystemObject')
    if ($members.Count -eq 0 -and -not $builtin -and -not $primaryRids.ContainsKey($rid)) {
        $results.Add((Write-AdFinding -Area $area -Check 'Empty group' -Target $group.Name -Status 'INFO' -Detail $group.DistinguishedName -Fix 'Check the group is not used in ACLs or GPO filtering, then delete it.'))
    }
    $broad = @($members | Where-Object { "$_" -match '^CN=(S-1-1-0|S-1-5-11|S-1-5-7),' -or ($byDn.ContainsKey("$_") -and (Test-AdBroadSid "$(Get-AdValue $byDn["$_"] 'objectSid')")) })
    if ($broad.Count -gt 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'Group contains everyone' -Target $group.Name -Status 'WARN' -Detail (($broad | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', ') -Fix 'Anything granted to this group is granted to nearly every account: remove the broad member.'))
    }
    $depth = Get-NestingDepth -Dn $group.DistinguishedName -Path @()
    if ($depth -gt $MaxDepth) {
        $results.Add((Write-AdFinding -Area $area -Check 'Deep nesting' -Target $group.Name -Status 'WARN' -Detail "$depth levels of parent groups" -Fix 'Flatten the nesting; deep chains make effective access hard to review and inflate Kerberos tokens.'))
    }
}

if ($results.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Group hygiene' -Target '(domain)' -Status 'OK' -Detail "$($groups.Count) groups checked.")) }

Export-AdReport -InputObject $results -Title 'Group hygiene' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
