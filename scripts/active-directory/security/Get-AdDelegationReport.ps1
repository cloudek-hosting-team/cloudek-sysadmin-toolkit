<#
.SYNOPSIS
    Lists every account and computer trusted for Kerberos delegation: unconstrained, constrained
    (with or without protocol transition) and resource-based constrained delegation (RBCD).

.DESCRIPTION
    Read-only. Delegation lets a service act as a user. Verdicts:
      - CRITICAL: unconstrained delegation (TRUSTED_FOR_DELEGATION) on anything that is not a
        writable DC; constrained delegation to a service on a domain controller (for example
        ldap/ or cifs/ on a DC), which can lead to domain takeover;
      - WARN: constrained delegation with protocol transition (TRUSTED_TO_AUTH_FOR_DELEGATION,
        "use any authentication protocol"), other constrained delegation, and RBCD entries
        (msDS-AllowedToActOnBehalfOfOtherIdentity) that should be reviewed.
    Domain controllers have unconstrained delegation by design and are skipped for that check.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDelegationReport.ps1 | Sort-Object Status

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Protect privileged accounts from delegation with "Account is sensitive and cannot be
    delegated" or the Protected Users group (see Get-AdTieringHints.ps1).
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
$filter = '(|(userAccountControl:1.2.840.113556.1.4.803:=524288)(userAccountControl:1.2.840.113556.1.4.803:=16777216)(msDS-AllowedToDelegateTo=*)(msDS-AllowedToActOnBehalfOfOtherIdentity=*))'
$objects = @(Get-ADObject -LDAPFilter $filter -Properties sAMAccountName, userAccountControl, 'msDS-AllowedToDelegateTo', 'msDS-AllowedToActOnBehalfOfOtherIdentity', objectClass, primaryGroupID @splat)
$dcNames = @(Get-ADDomainController -Filter * @splat | ForEach-Object { $_.HostName.Split('.')[0].ToLowerInvariant() })
$area = 'Security'

$results = foreach ($object in $objects) {
    $uac = Get-AdValue $object 'userAccountControl'
    $name = "$(Get-AdValue $object 'sAMAccountName')"
    $isDc = (Test-AdUacFlag $uac 'ServerTrustAccount') -or (Get-AdValue $object 'primaryGroupID') -eq 516
    $isRodc = (Test-AdUacFlag $uac 'PartialSecretsAccount') -or (Get-AdValue $object 'primaryGroupID') -eq 521

    if ((Test-AdUacFlag $uac 'TrustedForDelegation') -and -not $isDc -and -not $isRodc) {
        Write-AdFinding -Area $area -Check 'Unconstrained delegation' -Target $name -Status 'CRITICAL' -Detail "$($object.objectClass) trusted for delegation to any service" `
            -Fix 'Switch to constrained or resource-based delegation, or remove it. Any user or DC that authenticates to this host leaves a usable TGT on it.'
    }

    $targets = @(Get-AdValue $object 'msDS-AllowedToDelegateTo' | Where-Object { $_ })
    if ($targets.Count -gt 0) {
        $transition = Test-AdUacFlag $uac 'TrustedToAuthForDelegation'
        $toDc = @($targets | Where-Object { $_ -match '^[^/]+/(?<host>[^/:\.]+)' -and $dcNames -contains $Matches['host'].ToLowerInvariant() })
        $status = if ($toDc.Count -gt 0) { 'CRITICAL' } else { 'WARN' }
        $kind = if ($transition) { 'Constrained delegation with protocol transition' } else { 'Constrained delegation (Kerberos only)' }
        Write-AdFinding -Area $area -Check $kind -Target $name -Status $status -Detail ("To: " + ($targets -join ', ')) `
            -Fix $(if ($toDc.Count -gt 0) { 'Delegation to a service on a domain controller lets this account impersonate admins to the DC: remove it unless proven necessary.' } elseif ($transition) { 'Protocol transition lets the service impersonate any user without their password: confirm it is needed and protect the account as tier 0/1.' } else { 'Confirm the delegation is still needed and documented.' })
    }

    $rbcd = Get-AdValue $object 'msDS-AllowedToActOnBehalfOfOtherIdentity'
    if ($rbcd) {
        $rules = @()
        $principals = @('(could not decode)')
        try {
            $descriptor = $rbcd
            if ($rbcd -is [byte[]]) {
                $descriptor = New-Object System.DirectoryServices.ActiveDirectorySecurity
                $descriptor.SetSecurityDescriptorBinaryForm($rbcd)
            }
            $rules = @(ConvertTo-AdAccessRule -Descriptor $descriptor | Where-Object { $_.Type -eq 'Allow' })
            $principals = @($rules | ForEach-Object { $_.Principal })
        }
        catch { Write-Verbose "Could not decode RBCD descriptor on ${name}: $($_.Exception.Message)" }
        $broad = @($rules | Where-Object { Test-AdBroadSid $_.Sid })
        Write-AdFinding -Area $area -Check 'Resource-based constrained delegation' -Target $name -Status $(if ($broad.Count -gt 0) { 'CRITICAL' } else { 'WARN' }) `
            -Detail ("Allowed to act on behalf of users: " + ($principals -join ', ')) `
            -Fix 'Check each listed account really needs to impersonate users to this resource; unexpected entries are a common attack step.'
    }
}
if (@($results).Count -eq 0) {
    $results = @(Write-AdFinding -Area $area -Check 'Kerberos delegation' -Target '(domain)' -Status 'OK' -Detail 'No delegation configured outside domain controllers.')
}

Export-AdReport -InputObject $results -Title 'Kerberos delegation' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
