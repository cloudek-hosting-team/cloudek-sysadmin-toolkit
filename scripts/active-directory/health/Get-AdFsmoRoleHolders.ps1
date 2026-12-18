<#
.SYNOPSIS
    Lists the five FSMO role holders, checks they answer, and reports how much of the RID pool is left.

.DESCRIPTION
    Read-only. For the forest and the current domain it shows the Schema master, Domain naming
    master, PDC emulator, RID master and Infrastructure master, then checks:
      - each holder is a known DC and answers on LDAP (TCP 389);
      - placement hints: PDC emulator and RID master on the same DC (Microsoft's recommendation),
        and the Infrastructure master not on a Global Catalog unless every DC is a GC or the AD
        Recycle Bin is on;
      - the domain RID pool (rIDAvailablePool on the RID Manager$ object): WARN below 20% left,
        CRITICAL below 5%.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdFsmoRoleHolders.ps1 | Format-Table Check, Target, Status, Detail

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
$dcs = @(Get-ADDomainController -Filter * @splat)
$area = 'Health'

$roles = [ordered]@{
    'Schema master'         = $forest.SchemaMaster
    'Domain naming master'  = $forest.DomainNamingMaster
    'PDC emulator'          = $domain.PDCEmulator
    'RID master'            = $domain.RIDMaster
    'Infrastructure master' = $domain.InfrastructureMaster
}

$results = [System.Collections.Generic.List[object]]::new()
foreach ($role in $roles.Keys) {
    $holder = "$($roles[$role])"
    $known = @($dcs | Where-Object { $_.HostName -eq $holder }).Count -gt 0 -or $role -in 'Schema master', 'Domain naming master'
    $answers = Test-AdTcpPort -ComputerName $holder -Port 389
    $status = if (-not $answers) { 'CRITICAL' } elseif (-not $known) { 'WARN' } else { 'OK' }
    $fix = switch ($status) {
        'CRITICAL' { 'The role holder does not answer on LDAP. If the DC is gone for good, seize the role (Move-ADDirectoryServerOperationMasterRole -Force) only after making sure it will never return.' }
        'WARN' { 'The holder is not in this domain''s DC list: check for leftover metadata from a removed DC.' }
        default { '' }
    }
    $results.Add((Write-AdFinding -Area $area -Check $role -Target $holder -Status $status -Detail $(if ($answers) { 'answers on TCP 389' } else { 'no answer on TCP 389' }) -Fix $fix))
}

if ($domain.PDCEmulator -ne $domain.RIDMaster) {
    $results.Add((Write-AdFinding -Area $area -Check 'PDC and RID master placement' -Target "$($domain.PDCEmulator) / $($domain.RIDMaster)" -Status 'INFO' -Detail 'Held by different DCs.' -Fix 'Microsoft recommends keeping the PDC emulator and RID master on the same well-connected DC.'))
}

$infra = @($dcs | Where-Object { $_.HostName -eq $domain.InfrastructureMaster }) | Select-Object -First 1
$allGc = @($dcs | Where-Object { -not $_.IsGlobalCatalog }).Count -eq 0
$recycleBin = $false
try { $recycleBin = @((Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' @splat).EnabledScopes).Count -gt 0 } catch { Write-Verbose "Recycle Bin state unknown: $($_.Exception.Message)" }
if ($infra -and $infra.IsGlobalCatalog -and -not $allGc -and -not $recycleBin) {
    $results.Add((Write-AdFinding -Area $area -Check 'Infrastructure master placement' -Target $domain.InfrastructureMaster -Status 'WARN' -Detail 'On a Global Catalog while some DCs are not GCs and the Recycle Bin is off.' -Fix 'Move the role to a non-GC DC, make every DC a GC, or enable the AD Recycle Bin.'))
}

try {
    $ridManager = Get-ADObject -Identity "CN=RID Manager$,CN=System,$($domain.DistinguishedName)" -Properties rIDAvailablePool @splat
    $pool = [int64]$ridManager.rIDAvailablePool
    $total = [int64]($pool -shr 32)
    $issued = [int64]($pool -band 4294967295)
    $leftPercent = if ($total -gt 0) { [math]::Round((($total - $issued) / $total) * 100, 2) } else { 0 }
    $status = if ($leftPercent -lt 5) { 'CRITICAL' } elseif ($leftPercent -lt 20) { 'WARN' } else { 'OK' }
    $results.Add((Write-AdFinding -Area $area -Check 'RID pool remaining' -Target $domain.DNSRoot -Status $status -Detail "$issued of $total RIDs issued ($leftPercent% left)" -Fix $(if ($status -ne 'OK') { 'Find what creates so many objects; read Microsoft''s "Managing RID issuance" guidance before unlocking the 31st RID bit.' } else { '' })))
}
catch {
    $results.Add((Write-AdFinding -Area $area -Check 'RID pool remaining' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message))
}

Export-AdReport -InputObject $results -Title 'FSMO role holders' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
