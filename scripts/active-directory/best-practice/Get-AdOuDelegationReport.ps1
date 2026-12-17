<#
.SYNOPSIS
    Lists who has been delegated rights on each organizational unit, translated into readable
    rights and object types.

.DESCRIPTION
    Read-only. Reads the explicit (non-inherited) allow entries on every OU and skips default,
    read-only and admin entries, so what remains is the delegation someone set up (for example
    "Helpdesk: Reset-Password on user objects"). GUIDs are translated with the schema and the
    extended rights in the configuration partition. Verdicts:
      CRITICAL  a broad principal (Everyone, Authenticated Users, Domain Users, ...) holds a
                controlling right (GenericAll, WriteDacl, WriteOwner, GenericWrite, all properties,
                all extended rights);
      WARN      any other principal holds a controlling right;
      INFO      narrower delegations (create/delete children, specific properties, specific
                extended rights such as Reset Password).

.PARAMETER SearchBase
    Only OUs under this DN. Default: the whole domain.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdOuDelegationReport.ps1 -HtmlReport .\delegation.html

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string]$SearchBase,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$rootDse = Get-ADRootDSE @splat
$domain = Get-ADDomain @splat
if (-not $SearchBase) { $SearchBase = $domain.DistinguishedName }
$area = 'Best practice'
$empty = '00000000-0000-0000-0000-000000000000'

$guidNames = @{ $empty = 'all' }
try {
    foreach ($item in @(Get-ADObject -SearchBase $rootDse.schemaNamingContext -LDAPFilter '(schemaIDGUID=*)' -Properties lDAPDisplayName, schemaIDGUID @splat)) {
        $guidNames[([guid][byte[]]$item.schemaIDGUID).ToString()] = "$($item.lDAPDisplayName)"
    }
    foreach ($item in @(Get-ADObject -SearchBase "CN=Extended-Rights,$($rootDse.configurationNamingContext)" -LDAPFilter '(rightsGuid=*)' -Properties displayName, rightsGuid @splat)) {
        $guidNames["$($item.rightsGuid)".ToLowerInvariant()] = "$($item.displayName)"
    }
}
catch { Write-Verbose "GUID names not loaded: $($_.Exception.Message)" }
function Get-GuidName([string]$Guid) { if ($guidNames.ContainsKey($Guid)) { $guidNames[$Guid] } else { $Guid } }

# Default OU entries that are not delegations.
$skipSids = 'S-1-5-32-548', 'S-1-5-32-550', 'S-1-5-32-554', 'S-1-5-32-560', 'S-1-5-32-561', 'S-1-5-11', 'S-1-5-9'
$readOnly = 'ReadProperty', 'ListChildren', 'ReadControl', 'GenericRead', 'ListObject', 'GenericExecute'

$results = [System.Collections.Generic.List[object]]::new()
foreach ($ou in @(Get-ADOrganizationalUnit -SearchBase $SearchBase -Filter * @splat)) {
    try { $rules = @(Get-AdAccessRule -Identity $ou.DistinguishedName -ServerSplat $splat) }
    catch {
        $results.Add((Write-AdFinding -Area $area -Check 'OU delegation' -Target $ou.DistinguishedName -Status 'UNKNOWN' -Detail $_.Exception.Message))
        continue
    }
    foreach ($rule in $rules) {
        if ($rule.IsInherited -or $rule.Type -ne 'Allow' -or (Test-AdAdminSid $rule.Sid) -or $skipSids -contains $rule.Sid) { continue }
        $rights = @($rule.Rights -split ',\s*')
        if (@($rights | Where-Object { $readOnly -notcontains $_ }).Count -eq 0) { continue }
        $risky = @(Get-AdRiskyRight -Rule $rule)
        $status = if ($risky.Count -gt 0 -and (Test-AdBroadSid $rule.Sid)) { 'CRITICAL' } elseif ($risky.Count -gt 0) { 'WARN' } else { 'INFO' }
        $appliesTo = if ($rule.InheritedObjectType -eq $empty) { 'all objects' } else { "$(Get-GuidName $rule.InheritedObjectType) objects" }
        $detail = "{0}: {1} on {2}, applies to {3}" -f $rule.Principal, ($rights -join ', '), (Get-GuidName $rule.ObjectType), $appliesTo
        $results.Add((Write-AdFinding -Area $area -Check 'OU delegation' -Target $ou.DistinguishedName -Status $status -Detail $detail -Fix $(if ($status -ne 'INFO') { 'Narrow the delegation to the specific rights the team needs (for example Reset Password on user objects).' } else { '' })))
    }
}

Export-AdReport -InputObject $results -Title 'OU delegation' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
