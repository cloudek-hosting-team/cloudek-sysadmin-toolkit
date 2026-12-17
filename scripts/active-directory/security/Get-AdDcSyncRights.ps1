<#
.SYNOPSIS
    Lists every principal that can replicate secrets from the domain (DCSync).

.DESCRIPTION
    Read-only. Reads the domain root ACL for the replication extended rights:
      DS-Replication-Get-Changes                  1131f6aa-9c07-11d1-f79f-00c04fc2dcd2
      DS-Replication-Get-Changes-All              1131f6ad-9c07-11d1-f79f-00c04fc2dcd2
      DS-Replication-Get-Changes-In-Filtered-Set  89e95b76-444d-4c62-991a-0facbeda640c
    plus GenericAll and "all extended rights", which include them. Get-Changes together with
    Get-Changes-All lets the holder pull every password hash, including krbtgt (MITRE ATT&CK
    T1003.006). Verdicts:
      OK        domain controllers, Administrators, Domain/Enterprise Admins;
      WARN      Microsoft Entra Connect / cloud sync accounts (MSOL_*, Sync_*, AAD_*): needed for
                password hash sync but must be protected as tier 0;
      CRITICAL  anyone else with Get-Changes-All;
      INFO      principals with only Get-Changes (no secrets).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDcSyncRights.ps1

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
$domain = Get-ADDomain @splat
$getChanges = '1131f6aa-9c07-11d1-f79f-00c04fc2dcd2'
$getChangesAll = '1131f6ad-9c07-11d1-f79f-00c04fc2dcd2'
$filteredSet = '89e95b76-444d-4c62-991a-0facbeda640c'
$empty = '00000000-0000-0000-0000-000000000000'

$holders = @{}
foreach ($rule in @(Get-AdAccessRule -Identity $domain.DistinguishedName -ServerSplat $splat)) {
    if ($rule.Type -ne 'Allow') { continue }
    $rights = @($rule.Rights -split ',\s*')
    $granted = @()
    if ($rights -contains 'GenericAll' -or ($rights -contains 'ExtendedRight' -and $rule.ObjectType -eq $empty)) { $granted = @('Get-Changes', 'Get-Changes-All', 'Get-Changes-In-Filtered-Set') }
    elseif ($rights -contains 'ExtendedRight') {
        switch ($rule.ObjectType) {
            $getChanges { $granted = @('Get-Changes') }
            $getChangesAll { $granted = @('Get-Changes-All') }
            $filteredSet { $granted = @('Get-Changes-In-Filtered-Set') }
        }
    }
    if ($granted.Count -eq 0) { continue }
    if (-not $holders.ContainsKey($rule.Sid)) { $holders[$rule.Sid] = @{ Name = $rule.Principal; Rights = [System.Collections.Generic.HashSet[string]]::new() } }
    foreach ($right in $granted) { [void]$holders[$rule.Sid].Rights.Add($right) }
}

$results = foreach ($sid in $holders.Keys) {
    $entry = $holders[$sid]
    $rights = @($entry.Rights) | Sort-Object
    $canSync = $entry.Rights.Contains('Get-Changes-All')
    $status = 'INFO'
    $fix = ''
    if (Test-AdAdminSid $sid) { $status = 'OK' }
    elseif ($canSync -and $entry.Name -match '(^|\\)(MSOL_|Sync_|AAD_)') { $status = 'WARN'; $fix = 'Expected for Microsoft Entra Connect / cloud sync: protect the account and its server as tier 0.' }
    elseif ($canSync) { $status = 'CRITICAL'; $fix = 'Remove the replication rights from the domain root unless a documented product needs them; check who granted them.' }
    Write-AdFinding -Area 'Security' -Check 'DCSync rights' -Target $entry.Name -Status $status -Detail ("{0} ({1})" -f ($rights -join ', '), $sid) -Fix $fix
}

Export-AdReport -InputObject $results -Title 'DCSync rights' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
