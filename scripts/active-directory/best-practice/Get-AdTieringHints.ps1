<#
.SYNOPSIS
    Gives practical hints for separating admin tiers: privileged accounts that can be delegated,
    have SPNs or mailboxes, live next to normal users, and servers that should be treated as tier 0.

.DESCRIPTION
    Read-only. Not a full tiering assessment; a list of the most common gaps:
      WARN  enabled privileged account (adminCount=1) that is neither "sensitive and cannot be
            delegated" nor in Protected Users (its credentials can be delegated to any service);
      WARN  privileged account with a service principal name (it can be Kerberoasted);
      INFO  privileged account with an e-mail address (suggests daily use instead of a separate
            admin account);
      INFO  privileged account stored in the same OU as ordinary users;
      INFO  tier 0 servers found in the directory: enterprise CAs and Microsoft Entra Connect
            servers (from the MSOL_ account description) must be protected like DCs.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdTieringHints.ps1 | Where-Object Status -eq 'WARN'

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Background: Microsoft's enterprise access model (privileged access) on Microsoft Learn.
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
$area = 'Best practice'
$results = [System.Collections.Generic.List[object]]::new()

$protectedUsers = @()
try { $protectedUsers = @(Get-ADGroupMember -Identity "$($domain.DomainSID.Value)-525" -Recursive @splat | ForEach-Object { $_.DistinguishedName }) } catch { Write-Verbose 'Protected Users not readable.' }

$admins = @(Get-ADUser -LDAPFilter '(adminCount=1)' -Properties userAccountControl, servicePrincipalName, mail, Enabled @splat | Where-Object { (Get-AdValue $_ 'Enabled') -and $_.SamAccountName -ne 'krbtgt' })
foreach ($admin in $admins) {
    $uac = Get-AdValue $admin 'userAccountControl'
    if (-not (Test-AdUacFlag $uac 'NotDelegated') -and $protectedUsers -notcontains $admin.DistinguishedName) {
        $results.Add((Write-AdFinding -Area $area -Check 'Privileged account can be delegated' -Target $admin.SamAccountName -Status 'WARN' -Detail 'Not sensitive, not in Protected Users.' -Fix 'Tick "Account is sensitive and cannot be delegated" or add to Protected Users (test first).'))
    }
    if (@(Get-AdValue $admin 'servicePrincipalName' | Where-Object { $_ }).Count -gt 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'Privileged account has an SPN' -Target $admin.SamAccountName -Status 'WARN' -Detail (@(Get-AdValue $admin 'servicePrincipalName') -join ', ') -Fix 'Run services under a gMSA, not an admin account.'))
    }
    if (Get-AdValue $admin 'mail') {
        $results.Add((Write-AdFinding -Area $area -Check 'Privileged account has e-mail' -Target $admin.SamAccountName -Status 'INFO' -Detail 'mail attribute set' -Fix 'Use a separate, mail-less account for administration.'))
    }
    $parent = $admin.DistinguishedName -replace '^CN=[^,]+,', ''
    $neighbours = @(Get-ADUser -SearchBase $parent -SearchScope OneLevel -LDAPFilter '(!(adminCount=1))' -ResultSetSize 1 @splat)
    if ($neighbours.Count -gt 0) {
        $results.Add((Write-AdFinding -Area $area -Check 'Privileged account stored with ordinary users' -Target $admin.SamAccountName -Status 'INFO' -Detail $parent -Fix 'Move admin accounts to a dedicated OU where only tier 0 admins have rights.'))
    }
}

try {
    $config = (Get-ADRootDSE @splat).configurationNamingContext
    foreach ($ca in @(Get-ADObject -SearchBase "CN=Enrollment Services,CN=Public Key Services,CN=Services,$config" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties dNSHostName @splat)) {
        $results.Add((Write-AdFinding -Area $area -Check 'Tier 0 server: enterprise CA' -Target "$(Get-AdValue $ca 'dNSHostName')" -Status 'INFO' -Detail $ca.Name -Fix 'Manage it only from tier 0 admin workstations; restrict who can log on.'))
    }
}
catch { Write-Verbose 'Enrollment services not readable.' }
foreach ($sync in @(Get-ADUser -LDAPFilter '(sAMAccountName=MSOL_*)' -Properties description @splat)) {
    $description = "$(Get-AdValue $sync 'description')"
    $computer = if ($description -match 'running on computer (?<c>\S+)') { $Matches['c'].TrimEnd('.') } else { '(see description)' }
    $results.Add((Write-AdFinding -Area $area -Check 'Tier 0 server: Entra Connect' -Target $computer -Status 'INFO' -Detail "Sync account $($sync.SamAccountName)" -Fix 'This server can read every password hash: protect it like a domain controller.'))
}

if ($results.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Tiering hints' -Target $domain.DNSRoot -Status 'OK' -Detail 'No common gaps found.')) }

Export-AdReport -InputObject $results -Title 'Admin tiering hints' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
