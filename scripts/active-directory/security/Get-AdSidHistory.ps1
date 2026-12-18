<#
.SYNOPSIS
    Lists accounts and groups that carry SID history and flags entries that grant hidden privileges.

.DESCRIPTION
    Read-only. SID history keeps access working after a migration, but every SID in it is added to
    the user's logon token. Verdicts per SID:
      CRITICAL  the SID belongs to this domain (same-domain SID history is not created by normal
                migrations and is a known persistence technique);
      CRITICAL  the SID ends with a privileged RID (500, 512, 516, 518, 519, 498, 521) or is
                BUILTIN\Administrators;
      WARN      any other SID history (migration leftover: remove once resources are re-permissioned).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdSidHistory.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Trusts without SID filtering make SID history usable across the trust: see Get-AdTrustReport.ps1.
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
$domainSid = (Get-ADDomain @splat).DomainSID.Value
$objects = @(Get-ADObject -LDAPFilter '(sIDHistory=*)' -Properties sIDHistory, sAMAccountName, objectClass @splat)

$results = foreach ($object in $objects) {
    foreach ($entry in @(Get-AdValue $object 'sIDHistory')) {
        $sid = "$entry"
        $status = 'WARN'
        $why = 'migration leftover'
        if ($sid.StartsWith("$domainSid-")) { $status = 'CRITICAL'; $why = 'SID from this same domain' }
        elseif ($sid -eq 'S-1-5-32-544' -or $sid -match '-(500|512|516|518|519|498|521)$') { $status = 'CRITICAL'; $why = 'privileged SID' }
        Write-AdFinding -Area 'Security' -Check 'SID history' -Target "$(Get-AdValue $object 'sAMAccountName') ($($object.objectClass))" -Status $status -Detail "$sid - $why" `
            -Fix $(if ($status -eq 'CRITICAL') { 'Investigate who added it (replication metadata on sIDHistory) and remove it: this grants privileges invisibly.' } else { 'Re-permission resources to the current SID, then clear sIDHistory.' })
    }
}
if ($objects.Count -eq 0) { $results = @(Write-AdFinding -Area 'Security' -Check 'SID history' -Target '(domain)' -Status 'OK' -Detail 'No object has SID history.') }

Export-AdReport -InputObject $results -Title 'SID history' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
