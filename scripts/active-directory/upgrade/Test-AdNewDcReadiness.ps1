<#
.SYNOPSIS
    Pre-checks before promoting a new domain controller: functional levels, schema, SYSVOL
    replication engine, replication health, FSMO reachability and your own group memberships.

.DESCRIPTION
    Read-only. Run it before Install-ADDSDomainController. Blockers are CRITICAL:
      - Windows Server 2025 DCs need domain and forest functional level Windows Server 2016 or
        higher (Microsoft Learn);
      - Windows Server 2019 and later cannot be promoted while SYSVOL uses FRS;
      - current replication failures (a new DC copies whatever is broken);
      - an unreachable FSMO role holder (the RID master must issue the new DC a RID pool).
    WARN:
      - schema older than the target release (adprep needed: Schema Admins + Enterprise Admins);
      - you are not a Domain Admin (or Enterprise Admin when the schema must be updated).

.PARAMETER TargetRelease
    Windows Server release of the new DC: 2016, 2019, 2022 or 2025. Default 2025.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdNewDcReadiness.ps1 -TargetRelease 2025 -HtmlReport .\new-dc-precheck.html

.NOTES
    Minimum rights: Domain Users (read). Run from a domain-joined Windows machine so the group
    membership check works.
    Not covered: network, DNS and time on the new server itself; check those on the server.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateSet('2016', '2019', '2022', '2025')]
    [string]$TargetRelease = '2025',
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
$area = 'Upgrade'
$results = [System.Collections.Generic.List[object]]::new()

if ($TargetRelease -eq '2025') {
    foreach ($pair in @(@('Domain', "$($domain.DomainMode)"), @('Forest', "$($forest.ForestMode)"))) {
        $ok = $pair[1] -match '2016|2025'
        $results.Add((Write-AdFinding -Area $area -Check "$($pair[0]) functional level for a 2025 DC" -Target $pair[1] -Status $(if ($ok) { 'OK' } else { 'CRITICAL' }) -Detail $pair[1] -Fix $(if (-not $ok) { 'Raise the domain and forest functional levels to Windows Server 2016 first (Test-AdFunctionalLevelRaiseReadiness.ps1).' } else { '' })))
    }
}

foreach ($row in @(& "$PSScriptRoot/Get-AdSchemaVersion.ps1" -TargetRelease $TargetRelease -Server $Server)) {
    if ($row.Check -like 'Schema ready*') { $results.Add($row) }
}

foreach ($row in @(& "$PSScriptRoot/Get-AdSysvolMigrationState.ps1" -Server $Server)) {
    if ($row.Check -ne 'SYSVOL replication engine') { continue }
    if ($row.Status -eq 'CRITICAL' -and $TargetRelease -ne '2016') { $row.Fix = "Windows Server $TargetRelease cannot be promoted while SYSVOL uses FRS. $($row.Fix)" }
    $results.Add($row)
}

try {
    $failures = @(Get-ADReplicationFailure -Target $domain.DNSRoot -Scope Domain @splat | Where-Object { [int](Get-AdValue $_ 'FailureCount') -gt 0 })
    $results.Add((Write-AdFinding -Area $area -Check 'Replication failures' -Target $domain.DNSRoot -Status $(if ($failures.Count) { 'CRITICAL' } else { 'OK' }) -Detail "$($failures.Count) failing link(s)" -Fix $(if ($failures.Count) { 'Fix replication first: troubleshooting/Get-AdReplicationFailureExplainer.ps1.' } else { '' })))
}
catch { $results.Add((Write-AdFinding -Area $area -Check 'Replication failures' -Target $domain.DNSRoot -Status 'UNKNOWN' -Detail $_.Exception.Message)) }

foreach ($role in @(@('RID master', $domain.RIDMaster), @('PDC emulator', $domain.PDCEmulator), @('Domain naming master', $forest.DomainNamingMaster), @('Schema master', $forest.SchemaMaster))) {
    $open = Test-AdTcpPort -ComputerName $role[1] -Port 389
    $results.Add((Write-AdFinding -Area $area -Check "$($role[0]) reachable" -Target $role[1] -Status $(if ($open) { 'OK' } else { 'CRITICAL' }) -Detail $(if ($open) { 'TCP 389 open' } else { 'no answer on TCP 389' }) -Fix $(if (-not $open) { 'Bring the role holder back or move/seize the role before promoting.' } else { '' })))
}

try {
    $groups = @([System.Security.Principal.WindowsIdentity]::GetCurrent().Groups | ForEach-Object { $_.Value })
    $rootSid = (Get-ADDomain -Identity $forest.RootDomain @splat).DomainSID.Value
    $isDa = $groups -contains "$($domain.DomainSID.Value)-512" -or $groups -contains "$rootSid-519"
    $schemaNeeded = @($results | Where-Object { $_.Check -like 'Schema ready*' -and $_.Status -ne 'OK' }).Count -gt 0
    $isSchemaReady = ($groups -contains "$rootSid-518") -and ($groups -contains "$rootSid-519")
    $results.Add((Write-AdFinding -Area $area -Check 'Your rights' -Target ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name) -Status $(if ($isDa -and (-not $schemaNeeded -or $isSchemaReady)) { 'OK' } else { 'WARN' }) -Detail ("Domain/Enterprise Admin {0}; Schema+Enterprise Admin {1}; schema update needed {2}" -f $isDa, $isSchemaReady, $schemaNeeded) -Fix 'Use an account with the rights listed (just in time), and sign out and in again after group changes.'))
}
catch { $results.Add((Write-AdFinding -Area $area -Check 'Your rights' -Target '(current user)' -Status 'UNKNOWN' -Detail 'Could not read the current Windows token (run on a domain-joined Windows machine).')) }

$blockers = @($results | Where-Object { $_.Status -eq 'CRITICAL' }).Count
$results.Insert(0, (Write-AdFinding -Area $area -Check "Ready to add a Windows Server $TargetRelease DC" -Target $domain.DNSRoot -Status $(if ($blockers) { 'CRITICAL' } else { 'OK' }) -Detail $(if ($blockers) { "$blockers blocker(s) below" } else { 'No blockers found by these checks.' })))

Export-AdReport -InputObject $results -Title "New DC readiness (Windows Server $TargetRelease)" -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
