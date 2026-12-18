<#
.SYNOPSIS
    Lists system-assigned and user-assigned managed identities and the Azure roles each one holds.

.DESCRIPTION
    Read-only. Finds managed identities with Azure Resource Graph (resources with an identity block,
    and Microsoft.ManagedIdentity/userAssignedIdentities), then reads Azure RBAC role assignments
    with Get-AzRoleAssignment in the current subscription and matches them by principal ID.

    Verdicts:
      OK        identity holds only narrow roles, or none (system-assigned)
      WARN      user-assigned identity with no role assignment in this subscription (possibly unused),
                or Contributor at subscription scope or above
      CRITICAL  Owner, User Access Administrator or Role Based Access Control Administrator at
                subscription scope or above: whoever controls the resource controls the subscription

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzManagedIdentityRoles.ps1 | Where-Object Status -ne 'OK' | Format-Table Identity, Kind, Roles, Status

.NOTES
    Minimum role: Reader on the subscription.
    Modules: Az.Accounts, Az.ResourceGraph, Az.Resources. Run Connect-AzAccount and pick the
    subscription with Set-AzContext before running.
    Verified: identity.principalId (system-assigned), properties.principalId and properties.clientId
    (user-assigned) are ARM properties; PSRoleAssignment ObjectId, RoleDefinitionName and Scope checked
    against the installed module. Only role assignments visible from the current subscription are
    matched: roles in other subscriptions and Microsoft Graph application permissions are not shown.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Invoke-GraphQuery {
    # Pages through Azure Resource Graph results (1,000 rows a page).
    param([string]$Query, [string[]]$Subscription)
    $arguments = @{ Query = $Query; First = 1000 }
    if ($Subscription) { $arguments.Subscription = $Subscription }
    do {
        $page = Search-AzGraph @arguments
        $token = $null
        if ($null -eq $page) { break }
        if ($page.PSObject.Properties['Data']) { $page.Data; $token = $page.SkipToken } else { $page }
        $arguments.SkipToken = $token
    } while ($token)
}

function Export-Report {
    # Optional CSV and HTML copies of the result. Values are HTML-encoded by ConvertTo-Html.
    param([object[]]$Rows, [string]$Title, [string]$Csv, [string]$Html)
    if ($Csv) { $Rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding utf8 }
    if ($Html) {
        $head = '<title>{0}</title><style>body{{font-family:Segoe UI,Arial,sans-serif;font-size:13px}}table{{border-collapse:collapse}}th,td{{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}}th{{background:#f3f3f3}}</style>' -f [System.Net.WebUtility]::HtmlEncode($Title)
        $intro = '<h1>{0}</h1><p>Read-only report generated {1} UTC.</p>' -f [System.Net.WebUtility]::HtmlEncode($Title), (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')
        $document = ($Rows | ConvertTo-Html -Head $head -PreContent $intro | Out-String) -replace '<td>CRITICAL</td>', '<td style="background:#f8d7da">CRITICAL</td>' -replace '<td>WARN</td>', '<td style="background:#fff3cd">WARN</td>' -replace '<td>UNKNOWN</td>', '<td style="background:#e2e3e5">UNKNOWN</td>'
        $document | Out-File -LiteralPath $Html -Encoding utf8
    }
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }
$subscriptionScope = "/subscriptions/$($context.Subscription.Id)"

$query = "resources | where type =~ 'microsoft.managedidentity/userassignedidentities' or isnotempty(identity.principalId) | project name, type, resourceGroup, id, userAssigned = type =~ 'microsoft.managedidentity/userassignedidentities', principalId = iff(type =~ 'microsoft.managedidentity/userassignedidentities', tostring(properties.principalId), tostring(identity.principalId))"
$identities = @(Invoke-GraphQuery -Query $query -Subscription @($context.Subscription.Id) | Where-Object { $_.principalId })

$byPrincipal = @{}
foreach ($a in @(Get-AzRoleAssignment)) {
    if (-not $byPrincipal.ContainsKey($a.ObjectId)) { $byPrincipal[$a.ObjectId] = [System.Collections.Generic.List[object]]::new() }
    $byPrincipal[$a.ObjectId].Add($a)
}

$broad = { param($scope) $scope -eq '/' -or $scope -eq $subscriptionScope -or $scope -like '/providers/Microsoft.Management/managementGroups/*' }
$accessRoles = 'Owner', 'User Access Administrator', 'Role Based Access Control Administrator'

$rows = foreach ($i in $identities) {
    $assignments = if ($byPrincipal.ContainsKey($i.principalId)) { @($byPrincipal[$i.principalId]) } else { @() }
    $status = 'OK'; $fix = ''
    if (@($assignments | Where-Object { $accessRoles -contains $_.RoleDefinitionName -and (& $broad $_.Scope) }).Count) {
        $status = 'CRITICAL'; $fix = 'Replace with the narrowest role at resource group or resource scope; anyone who can run code on this resource inherits the role.'
    } elseif (@($assignments | Where-Object { $_.RoleDefinitionName -eq 'Contributor' -and (& $broad $_.Scope) }).Count) {
        $status = 'WARN'; $fix = 'Scope Contributor down to the resource groups the workload actually changes.'
    } elseif ($i.userAssigned -and $assignments.Count -eq 0) {
        $status = 'WARN'; $fix = 'No role in this subscription: check whether it is attached to anything or used elsewhere, and delete it if unused.'
    }
    $roles = @($assignments | ForEach-Object {
            $where = if ($_.Scope -eq $subscriptionScope) { 'subscription' } else { ($_.Scope -split '/')[-1] }
            "$($_.RoleDefinitionName) @ $where"
        }) -join '; '
    [pscustomobject]@{
        Identity      = $i.name
        Kind          = if ($i.userAssigned) { 'User-assigned' } else { "System-assigned ($($i.type))" }
        ResourceGroup = $i.resourceGroup
        Roles         = if ($roles) { $roles } else { 'none' }
        Status        = $status
        Fix           = $fix
        PrincipalId   = $i.principalId
        ResourceId    = $i.id
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure managed identities and roles: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
