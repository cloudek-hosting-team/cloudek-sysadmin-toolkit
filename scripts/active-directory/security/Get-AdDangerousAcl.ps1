<#
.SYNOPSIS
    Finds non-admin principals with controlling rights on the most sensitive AD objects: the domain
    root, AdminSDHolder, the Domain Controllers OU, the Users and Computers containers and every
    Group Policy object.

.DESCRIPTION
    Read-only. Controlling rights are GenericAll, GenericWrite, WriteDacl, WriteOwner, write to all
    properties and all extended rights. Whoever holds them on these objects can usually become a
    domain admin (for example by editing a GPO linked to domain controllers).
    Verdicts: CRITICAL when the principal is broad (Everyone, Authenticated Users, Domain Users,
    Domain Computers, BUILTIN\Users) or the object is a GPO linked to the Domain Controllers OU;
    WARN for any other non-admin principal (often old Exchange or delegation leftovers).
    Deny entries and well-known admin principals are ignored. GPO file permissions in SYSVOL are
    not checked here.

.PARAMETER SkipGpo
    Do not check Group Policy objects (faster in large domains).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDangerousAcl.ps1 -HtmlReport .\acl.html

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$SkipGpo,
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
$dn = $domain.DistinguishedName
$area = 'Security'

$targets = [ordered]@{
    'Domain root'             = $dn
    'AdminSDHolder'           = "CN=AdminSDHolder,CN=System,$dn"
    'Domain Controllers OU'   = $domain.DomainControllersContainer
    'Users container'         = $domain.UsersContainer
    'Computers container'     = $domain.ComputersContainer
}
$dcGpoLinks = @()
try {
    $dcOu = Get-ADObject -Identity $domain.DomainControllersContainer -Properties gPLink @splat
    $dcGpoLinks = @([regex]::Matches("$(Get-AdValue $dcOu 'gPLink')", '\{[0-9A-Fa-f\-]{36}\}') | ForEach-Object { $_.Value.ToUpperInvariant() })
}
catch { Write-Verbose 'Domain Controllers OU gPLink not readable.' }

if (-not $SkipGpo) {
    foreach ($gpo in @(Get-ADObject -SearchBase "CN=Policies,CN=System,$dn" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName @splat)) {
        $targets["GPO $(Get-AdValue $gpo 'displayName') $($gpo.Name)"] = $gpo.DistinguishedName
    }
}

$results = [System.Collections.Generic.List[object]]::new()
foreach ($label in $targets.Keys) {
    $identity = $targets[$label]
    try { $rules = @(Get-AdAccessRule -Identity $identity -ServerSplat $splat) }
    catch {
        $results.Add((Write-AdFinding -Area $area -Check 'Controlling rights' -Target $label -Status 'UNKNOWN' -Detail $_.Exception.Message))
        continue
    }
    $linkedToDcs = $label -like 'GPO *' -and @($dcGpoLinks | Where-Object { $label.ToUpperInvariant().Contains($_) }).Count -gt 0
    $found = 0
    foreach ($rule in $rules) {
        $rights = @(Get-AdRiskyRight -Rule $rule)
        if ($rights.Count -eq 0 -or (Test-AdAdminSid $rule.Sid)) { continue }
        $found++
        $status = if ((Test-AdBroadSid $rule.Sid) -or $linkedToDcs) { 'CRITICAL' } else { 'WARN' }
        $results.Add((Write-AdFinding -Area $area -Check 'Controlling rights' -Target $label -Status $status `
                    -Detail ("{0} has {1}{2}{3}" -f $rule.Principal, ($rights -join ', '), $(if ($rule.IsInherited) { ' (inherited)' } else { '' }), $(if ($linkedToDcs) { '; GPO is linked to Domain Controllers' } else { '' })) `
                    -Fix 'Remove the ACE unless it is a documented delegation; for old Exchange permissions apply Microsoft''s Exchange AD split-permission fixes.'))
    }
    if ($found -eq 0 -and $label -notlike 'GPO *') { $results.Add((Write-AdFinding -Area $area -Check 'Controlling rights' -Target $label -Status 'OK' -Detail 'Only admin principals hold controlling rights.')) }
}

Export-AdReport -InputObject $results -Title 'Dangerous ACLs' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
