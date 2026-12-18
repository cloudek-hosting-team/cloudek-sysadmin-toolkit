<#
.SYNOPSIS
    Finds service principal names registered on more than one account, and duplicate
    user principal names.

.DESCRIPTION
    Read-only. A duplicate SPN makes the KDC refuse or mis-issue tickets for that service, so
    Kerberos fails (often KRB_AP_ERR_MODIFIED or event 11 on DCs) and clients fall back to NTLM.
    A duplicate UPN breaks sign-in for both accounts and directory synchronization.
    Verdicts: CRITICAL for each duplicate SPN, WARN for each duplicate UPN. SPN comparison ignores
    case. With -GlobalCatalog the whole forest is searched through a Global Catalog (port 3268).

.PARAMETER GlobalCatalog
    Search the whole forest via a Global Catalog.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Find-AdDuplicateSpn.ps1 -GlobalCatalog

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Cross-check with "setspn -X -F". Remove the wrong registration with "setspn -D <spn> <account>".
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$GlobalCatalog,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$search = @{}
if ($GlobalCatalog) {
    $forestRoot = (Get-ADForest @splat).RootDomain
    $gc = (Get-ADDomainController -Discover -Service GlobalCatalog -DomainName $forestRoot).HostName | Select-Object -First 1
    $search = @{ Server = "${gc}:3268"; SearchBase = '' }
}
else { $search = $splat }
$area = 'Troubleshooting'

$owners = @{}
foreach ($object in @(Get-ADObject -LDAPFilter '(servicePrincipalName=*)' -Properties servicePrincipalName, sAMAccountName @search)) {
    foreach ($spn in @(Get-AdValue $object 'servicePrincipalName')) {
        $key = "$spn".ToLowerInvariant()
        if (-not $owners.ContainsKey($key)) { $owners[$key] = [System.Collections.Generic.List[string]]::new() }
        $owners[$key].Add("$(Get-AdValue $object 'sAMAccountName')")
    }
}
$results = [System.Collections.Generic.List[object]]::new()
foreach ($key in ($owners.Keys | Sort-Object)) {
    $accounts = @($owners[$key] | Sort-Object -Unique)
    if ($accounts.Count -gt 1) {
        $results.Add((Write-AdFinding -Area $area -Check 'Duplicate SPN' -Target $key -Status 'CRITICAL' -Detail ($accounts -join ', ') -Fix 'Keep the SPN only on the account the service runs as: setspn -D <spn> <other account>.'))
    }
}

$upns = @{}
foreach ($user in @(Get-ADObject -LDAPFilter '(userPrincipalName=*)' -Properties userPrincipalName, sAMAccountName @search)) {
    $key = "$(Get-AdValue $user 'userPrincipalName')".ToLowerInvariant()
    if (-not $upns.ContainsKey($key)) { $upns[$key] = [System.Collections.Generic.List[string]]::new() }
    $upns[$key].Add("$(Get-AdValue $user 'sAMAccountName')")
}
foreach ($key in ($upns.Keys | Sort-Object)) {
    if ($upns[$key].Count -gt 1) {
        $results.Add((Write-AdFinding -Area $area -Check 'Duplicate UPN' -Target $key -Status 'WARN' -Detail ($upns[$key] -join ', ') -Fix 'Give each account a unique userPrincipalName.'))
    }
}
if ($results.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Duplicate SPN / UPN' -Target $(if ($GlobalCatalog) { 'forest' } else { 'domain' }) -Status 'OK' -Detail "$($owners.Count) SPNs and $($upns.Count) UPNs checked.")) }

Export-AdReport -InputObject $results -Title 'Duplicate SPNs and UPNs' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
