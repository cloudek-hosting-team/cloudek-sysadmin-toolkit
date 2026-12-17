<#
.SYNOPSIS
    Lists who holds Owner, Contributor and access-management roles in the subscription, and flags
    guests, deleted principals and direct user assignments at subscription scope.

.DESCRIPTION
    Read-only. Reads Azure RBAC role assignments with Get-AzRoleAssignment for the current subscription,
    including assignments inherited from management groups and those on resource groups and resources.

    Verdicts:
      OK        assignment looks normal
      WARN      Contributor held by a guest; a user assigned directly (not through a group) at
                subscription or management group scope; a service principal with Owner; an
                assignment to a principal that no longer exists (ObjectType Unknown); more than
                -MaxOwners Owner assignments at subscription scope
      CRITICAL  Owner, User Access Administrator or Role Based Access Control Administrator held by a
                guest account

.PARAMETER AllRoles
    List every role assignment, not only privileged roles.

.PARAMETER MaxOwners
    Warn when more principals than this hold Owner at subscription scope or above. Default 3.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzPrivilegedRoleAssignments.ps1 | Where-Object Status -ne 'OK' | Format-Table Role, DisplayName, ObjectType, Scope, Finding

.NOTES
    Minimum role: Reader on the subscription, plus permission to read users, groups and service
    principals in Microsoft Entra ID (members have this by default; guests may not). Without directory
    read, every principal shows as Unknown, which this script would wrongly report as deleted: check
    the first rows before acting.
    Modules: Az.Accounts, Az.Resources. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: PSRoleAssignment properties RoleDefinitionName, DisplayName, SignInName, ObjectId,
    ObjectType and Scope checked against the installed module. Eligible (PIM) assignments are not
    returned by Get-AzRoleAssignment; only active ones are. Last sign-in of each principal needs
    Microsoft Graph and is not checked here; see the microsoft-365 scripts for guest activity.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [switch]$AllRoles,
    [ValidateRange(1, 100)]
    [int]$MaxOwners = 3,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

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

$privileged = 'Owner', 'Contributor', 'User Access Administrator', 'Role Based Access Control Administrator'
$accessRoles = 'Owner', 'User Access Administrator', 'Role Based Access Control Administrator'

$assignments = @(Get-AzRoleAssignment | Where-Object { $AllRoles -or $privileged -contains $_.RoleDefinitionName })
$topLevel = { param($scope) $scope -eq '/' -or $scope -eq $subscriptionScope -or $scope -like '/providers/Microsoft.Management/managementGroups/*' }
$ownerCount = @($assignments | Where-Object { $_.RoleDefinitionName -eq 'Owner' -and (& $topLevel $_.Scope) } | ForEach-Object { $_.ObjectId } | Sort-Object -Unique).Count

$rows = foreach ($a in $assignments) {
    $isGuest = [string]$a.SignInName -like '*#EXT#*'
    $status = 'OK'; $finding = ''; $fix = ''
    if ($isGuest -and $accessRoles -contains $a.RoleDefinitionName) {
        $status = 'CRITICAL'; $finding = 'guest account can manage access'
        $fix = 'Remove the assignment or replace it with a member account under PIM; guests should not control access to the subscription.'
    } elseif ($a.ObjectType -eq 'Unknown') {
        $status = 'WARN'; $finding = 'principal not found (deleted?)'
        $fix = 'If the principal was deleted, remove the orphaned assignment (it shows as "Identity not found" in the portal).'
    } elseif ($isGuest) {
        $status = 'WARN'; $finding = 'guest account with write access'
        $fix = 'Confirm the guest still needs it; scope it to a resource group and set an access review.'
    } elseif ($a.ObjectType -eq 'ServicePrincipal' -and $a.RoleDefinitionName -eq 'Owner') {
        $status = 'WARN'; $finding = 'service principal is Owner'
        $fix = 'Pipelines rarely need Owner; use Contributor plus a constrained RBAC Administrator role.'
    } elseif ($a.ObjectType -eq 'User' -and (& $topLevel $a.Scope) -and $privileged -contains $a.RoleDefinitionName) {
        $status = 'WARN'; $finding = 'user assigned directly at subscription or management group scope'
        $fix = 'Assign through a group and make it eligible in Privileged Identity Management instead of permanent.'
    }
    [pscustomobject]@{
        Role        = $a.RoleDefinitionName
        DisplayName = $a.DisplayName
        SignInName  = $a.SignInName
        ObjectType  = $a.ObjectType
        Scope       = $a.Scope
        Finding     = $finding
        Status      = $status
        Fix         = $fix
        ObjectId    = $a.ObjectId
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @{ CRITICAL = 0; WARN = 1; OK = 2 }[$_.Status] } }, Role, DisplayName)
if ($ownerCount -gt $MaxOwners) {
    $rows = @([pscustomobject]@{ Role = 'Owner'; DisplayName = "$ownerCount principals"; SignInName = ''; ObjectType = ''; Scope = $subscriptionScope; Finding = "more than $MaxOwners Owners at subscription scope or above"; Status = 'WARN'; Fix = 'Reduce standing Owners; use PIM eligible assignments and break-glass accounts only.'; ObjectId = '' }) + $rows
}
Export-Report -Rows $rows -Title "Azure privileged role assignments: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
