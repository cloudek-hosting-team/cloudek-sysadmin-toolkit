<#
.SYNOPSIS
    Checks AdminSDHolder for unexpected write permissions and finds accounts left with adminCount=1
    after they stopped being privileged.

.DESCRIPTION
    Read-only. Every 60 minutes SDProp copies the AdminSDHolder ACL onto all members of the
    protected groups (Domain Admins, Administrators, Account/Server/Print/Backup Operators, ...).
    An attacker who adds an ACE to AdminSDHolder gets it back on every admin account, so:
      - CRITICAL: a broad principal (Everyone, Authenticated Users, Domain Users, ...) holds a
        controlling right (GenericAll, GenericWrite, WriteDacl, WriteOwner, all properties, all
        extended rights) on AdminSDHolder;
      - WARN: any other non-admin principal holds such a right;
      - WARN: "orphaned" accounts with adminCount=1 that are no longer in a protected group
        (inheritance stays disabled on them, so delegated OU permissions do not apply).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdAdminSdHolderReport.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: Domain Users (read; nTSecurityDescriptor is readable by Authenticated Users by
    default). Needs the ActiveDirectory module (RSAT).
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
$forest = Get-ADForest @splat
$area = 'Security'
$adminSdHolder = "CN=AdminSDHolder,CN=System,$($domain.DistinguishedName)"
$results = [System.Collections.Generic.List[object]]::new()

$risky = 0
foreach ($rule in @(Get-AdAccessRule -Identity $adminSdHolder -ServerSplat $splat)) {
    $rights = @(Get-AdRiskyRight -Rule $rule)
    if ($rights.Count -eq 0 -or (Test-AdAdminSid $rule.Sid)) { continue }
    $risky++
    $status = if (Test-AdBroadSid $rule.Sid) { 'CRITICAL' } else { 'WARN' }
    $results.Add((Write-AdFinding -Area $area -Check 'AdminSDHolder ACL' -Target $rule.Principal -Status $status -Detail ("{0} ({1})" -f ($rights -join ', '), $rule.Sid) -Fix 'Remove the ACE from AdminSDHolder unless it is documented; SDProp copies it to every protected account within 60 minutes.'))
}
if ($risky -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'AdminSDHolder ACL' -Target $adminSdHolder -Status 'OK' -Detail 'No controlling rights for non-admin principals.')) }

$rootSid = $domain.DomainSID.Value
try { $rootSid = (Get-ADDomain -Identity $forest.RootDomain @splat).DomainSID.Value } catch { Write-Verbose 'Forest root SID not readable; using this domain.' }
$protectedMembers = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($sid in (Get-AdProtectedGroupSid -DomainSid $domain.DomainSID.Value -RootDomainSid $rootSid)) {
    try {
        $groupServer = if ($sid -match '-(518|519|527)$' -and $forest.RootDomain -ne $domain.DNSRoot) { @{ Server = $forest.RootDomain } } else { $splat }
        foreach ($member in @(Get-ADGroupMember -Identity $sid -Recursive @groupServer)) { [void]$protectedMembers.Add($member.DistinguishedName) }
    }
    catch { Write-Verbose "Group $sid not readable: $($_.Exception.Message)" }
}

$orphans = @(Get-ADObject -LDAPFilter '(&(adminCount=1)(|(objectClass=user)(objectClass=group)))' -Properties sAMAccountName, objectSid @splat | Where-Object {
        $sid = "$(Get-AdValue $_ 'objectSid')"
        -not $protectedMembers.Contains($_.DistinguishedName) -and $sid -notmatch '-(500|502)$' -and (Get-AdProtectedGroupSid -DomainSid $domain.DomainSID.Value -RootDomainSid $rootSid) -notcontains $sid
    })
foreach ($orphan in $orphans) {
    $results.Add((Write-AdFinding -Area $area -Check 'Orphaned adminCount=1' -Target "$(Get-AdValue $orphan 'sAMAccountName')" -Status 'WARN' -Detail $orphan.DistinguishedName -Fix 'Not in a protected group any more: clear adminCount and re-enable permission inheritance on the object.'))
}
if ($orphans.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Orphaned adminCount=1' -Target '(domain)' -Status 'OK' -Detail 'None found.')) }

Export-AdReport -InputObject $results -Title 'AdminSDHolder and protected accounts' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
