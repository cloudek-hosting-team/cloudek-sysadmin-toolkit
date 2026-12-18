<#
.SYNOPSIS
    Reports ms-DS-MachineAccountQuota and the computers that were created by ordinary users.

.DESCRIPTION
    Read-only. By default every authenticated user may join up to 10 computers to the domain
    (ms-DS-MachineAccountQuota = 10). An attacker with any account can use this to create a
    computer object, a building block for resource-based delegation and AD CS attacks.
    Verdicts: WARN when the quota is above 0. Computers whose ms-DS-CreatorSID is set were created
    through the quota; they are listed as INFO (created in the last -Days days) so you can see who
    relies on it before setting the quota to 0.

.PARAMETER Days
    How far back to list computers created through the quota. Default 365.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdMachineAccountQuota.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Fix: delegate "Create computer objects" on the target OUs to a join group, then set the quota
    to 0 on the domain object.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$Days = 365,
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
$domainObject = Get-ADObject -Identity $domain.DistinguishedName -Properties 'ms-DS-MachineAccountQuota' @splat
$quota = Get-AdValue $domainObject 'ms-DS-MachineAccountQuota'
$results = [System.Collections.Generic.List[object]]::new()
$results.Add((Write-AdFinding -Area 'Security' -Check 'ms-DS-MachineAccountQuota' -Target $domain.DNSRoot -Status $(if ([int]$quota -gt 0) { 'WARN' } else { 'OK' }) -Detail "$quota" -Fix $(if ([int]$quota -gt 0) { 'Delegate computer creation to a join group on the right OUs, then set the quota to 0.' } else { '' })))

$since = (Get-Date).AddDays(-$Days)
$created = @(Get-ADComputer -LDAPFilter '(ms-DS-CreatorSID=*)' -Properties 'ms-DS-CreatorSID', whenCreated @splat | Where-Object { $_.whenCreated -ge $since })
foreach ($group in ($created | Group-Object { "$(Get-AdValue $_ 'ms-DS-CreatorSID')" })) {
    $results.Add((Write-AdFinding -Area 'Security' -Check 'Computers created through the quota' -Target (Get-AdSidName $group.Name) -Status 'INFO' -Detail ("{0} computer(s): {1}" -f $group.Count, (($group.Group | Select-Object -First 10 | ForEach-Object { $_.Name }) -join ', '))))
}

Export-AdReport -InputObject $results -Title 'Machine account quota' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
