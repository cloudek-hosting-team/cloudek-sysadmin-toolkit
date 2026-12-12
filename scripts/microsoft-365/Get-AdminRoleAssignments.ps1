<#
.SYNOPSIS
    Lists who holds privileged Microsoft Entra (Azure AD) directory roles.

.DESCRIPTION
    Read-only. Enumerates active directory role assignments through Microsoft Graph and shows role,
    principal and principal type. Use it to find too many Global Administrators, shared accounts
    and service principals with high roles.

.PARAMETER OutputCsv
    Optional CSV path.

.EXAMPLE
    .\Get-AdminRoleAssignments.ps1 -OutputCsv .\admin-roles.csv

.NOTES
    Needs Microsoft.Graph.Identity.Governance and delegated permission RoleManagement.Read.Directory
    (plus Directory.Read.All). Status: syntax-checked and linted; run it on a test tenant first.
    Output includes user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [string]$OutputCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Identity.Governance', 'Microsoft.Graph.Identity.DirectoryManagement') {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        throw "Install the module first: Install-Module $module -Scope CurrentUser"
    }
    Import-Module $module
}
Connect-MgGraph -Scopes 'RoleManagement.Read.Directory', 'Directory.Read.All' -NoWelcome | Out-Null

$roleNames = @{}
Get-MgRoleManagementDirectoryRoleDefinition -All | ForEach-Object { $roleNames[$_.Id] = $_.DisplayName }

$rows = Get-MgRoleManagementDirectoryRoleAssignment -All -ExpandProperty Principal | ForEach-Object {
    $principal = $_.Principal
    $type = if ($principal.AdditionalProperties.ContainsKey('@odata.type')) { ($principal.AdditionalProperties['@odata.type'] -replace '#microsoft.graph.', '') } else { '' }
    $name = if ($principal.AdditionalProperties.ContainsKey('userPrincipalName')) { $principal.AdditionalProperties['userPrincipalName'] }
            elseif ($principal.AdditionalProperties.ContainsKey('displayName')) { $principal.AdditionalProperties['displayName'] }
            else { $_.PrincipalId }
    [pscustomobject]@{
        Role          = $roleNames[$_.RoleDefinitionId]
        Principal     = $name
        PrincipalType = $type
        Scope         = $_.DirectoryScopeId
    }
}

$rows | Sort-Object Role, Principal | Format-Table -AutoSize
$globalAdmins = @($rows | Where-Object { $_.Role -eq 'Global Administrator' }).Count
Write-Host "Global Administrator assignments: $globalAdmins (Microsoft suggests fewer than five)"
if ($OutputCsv) {
    $rows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Report written to $OutputCsv (private: contains user data)"
}
Disconnect-MgGraph | Out-Null
