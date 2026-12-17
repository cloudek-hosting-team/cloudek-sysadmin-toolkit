<#
.SYNOPSIS
    Inventory of managed service accounts (gMSA, sMSA, dMSA) and of user accounts that are used as
    service accounts.

.DESCRIPTION
    Read-only. Managed service accounts rotate their own long passwords and are the preferred way to
    run services. Verdicts:
      CRITICAL  a broad principal (Everyone, Authenticated Users, Domain Users, Domain Computers)
                may retrieve a gMSA password;
      WARN      gMSA nobody may retrieve (unused or misconfigured);
      WARN      user-based service account with a password older than -MaxPasswordAgeDays
                (candidate for a gMSA);
      INFO / OK the rest.
    User accounts count as service accounts when they have an SPN or their name matches
    -NamePattern.

.PARAMETER NamePattern
    Regular expression for service-account names. Default '^(svc|sa|srv|service)[-_.]'.

.PARAMETER MaxPasswordAgeDays
    Password age that counts as old for user-based service accounts. Default 365.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdServiceAccountInventory.ps1 -NamePattern '^svc'

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string]$NamePattern = '^(svc|sa|srv|service)[-_.]',
    [ValidateRange(30, 3650)]
    [int]$MaxPasswordAgeDays = 365,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$results = [System.Collections.Generic.List[object]]::new()

foreach ($msa in @(Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword, ServicePrincipalNames, Enabled, LastLogonDate, objectClass @splat)) {
    $retrievers = @(Get-AdValue $msa 'PrincipalsAllowedToRetrieveManagedPassword' | Where-Object { $_ })
    $broad = @()
    foreach ($principal in $retrievers) {
        try { $sid = "$((Get-ADObject -Identity "$principal" -Properties objectSid @splat).objectSid)" } catch { $sid = '' }
        if (Test-AdBroadSid $sid) { $broad += "$principal" }
    }
    $class = "$($msa.objectClass)"
    $status = if ($broad.Count -gt 0) { 'CRITICAL' } elseif ($class -eq 'msDS-GroupManagedServiceAccount' -and $retrievers.Count -eq 0) { 'WARN' } else { 'OK' }
    $results.Add([pscustomobject]@{
            Name            = $msa.SamAccountName
            Kind            = switch ($class) { 'msDS-GroupManagedServiceAccount' { 'gMSA' } 'msDS-ManagedServiceAccount' { 'sMSA' } 'msDS-DelegatedManagedServiceAccount' { 'dMSA' } default { $class } }
            Enabled         = Get-AdValue $msa 'Enabled'
            PasswordAgeDays = $null
            LastLogon       = Get-AdValue $msa 'LastLogonDate'
            Spns            = (@(Get-AdValue $msa 'ServicePrincipalNames') -join '; ')
            RetrievedBy     = (@($retrievers | ForEach-Object { ("$_" -split ',')[0] -replace '^CN=' }) -join ', ')
            Status          = $status
            Fix             = switch ($status) { 'CRITICAL' { 'Limit password retrieval to a group of the servers that run the service.' } 'WARN' { 'No host may retrieve the password: remove the account if unused.' } default { '' } }
        })
}

$users = @(Get-ADUser -LDAPFilter '(&(objectCategory=person)(objectClass=user))' -Properties servicePrincipalName, PasswordLastSet, PasswordNeverExpires, LastLogonDate, Enabled @splat | Where-Object {
        $_.SamAccountName -ne 'krbtgt' -and (@(Get-AdValue $_ 'servicePrincipalName' | Where-Object { $_ }).Count -gt 0 -or $_.SamAccountName -match $NamePattern)
    })
foreach ($user in $users) {
    $age = Get-AdDaysSince (Get-AdValue $user 'PasswordLastSet')
    $status = if ($null -ne $age -and $age -gt $MaxPasswordAgeDays) { 'WARN' } else { 'INFO' }
    $results.Add([pscustomobject]@{
            Name            = $user.SamAccountName
            Kind            = 'User account'
            Enabled         = Get-AdValue $user 'Enabled'
            PasswordAgeDays = $age
            LastLogon       = Get-AdValue $user 'LastLogonDate'
            Spns            = (@(Get-AdValue $user 'servicePrincipalName') -join '; ')
            RetrievedBy     = ''
            Status          = $status
            Fix             = $(if ($status -eq 'WARN') { 'Move the service to a gMSA, or rotate the password and document the owner.' } else { 'Consider moving to a gMSA.' })
        })
}

Export-AdReport -InputObject $results -Title 'Service accounts' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
