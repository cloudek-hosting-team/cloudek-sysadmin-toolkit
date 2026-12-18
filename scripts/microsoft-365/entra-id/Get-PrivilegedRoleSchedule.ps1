<#
.SYNOPSIS
    Shows who holds privileged Entra ID roles permanently, who is only eligible through Privileged
    Identity Management (PIM), and which guests or apps hold admin roles.

.DESCRIPTION
    Read-only. Get-AdminRoleAssignments.ps1 lists active role assignments. This script adds the PIM
    view: for each privileged role it reads the active assignment schedules (permanent or time-bound,
    and whether they were activated from eligibility) and the eligibility schedules, and returns one
    row per principal and role.

    Verdicts:
      CRITICAL  a guest holds a privileged role; or more than -MaxPermanentGlobalAdmins accounts are
                permanent Global Administrators
      WARN      permanent (never-expiring) active assignment of a privileged role; a service
                principal with a privileged role; an eligibility that ends within 14 days
      OK        eligible through PIM, or active for a limited time

.PARAMETER AllRoles
    Report every role, not only the privileged list in this script.

.PARAMETER MaxPermanentGlobalAdmins
    Permanent Global Administrators you accept (normally your emergency access accounts). Default 2.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-PrivilegedRoleSchedule.ps1

.EXAMPLE
    .\Get-PrivilegedRoleSchedule.ps1 -AllRoles -CsvPath .\roles.csv

.NOTES
    Modules: Microsoft.Graph.Identity.Governance, Microsoft.Graph.DirectoryObjects.
    Delegated scopes: RoleAssignmentSchedule.Read.Directory, RoleEligibilitySchedule.Read.Directory,
    RoleManagement.Read.Directory, Directory.Read.All (to resolve names).
    Role: Global Reader, Security Reader or Privileged Role Administrator.
    PIM schedules need Microsoft Entra ID P2 (or Entra ID Governance). Without it the script says so
    and stops; use Get-AdminRoleAssignments.ps1 instead.
    Verified against Microsoft Learn: least privileged permissions for roleAssignmentSchedules and
    roleEligibilitySchedules. Role template IDs are the documented built-in role IDs.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [switch]$AllRoles,

    [ValidateRange(0, 10)]
    [int]$MaxPermanentGlobalAdmins = 2,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Identity.Governance', 'Microsoft.Graph.DirectoryObjects') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'RoleAssignmentSchedule.Read.Directory', 'RoleEligibilitySchedule.Read.Directory', 'RoleManagement.Read.Directory', 'Directory.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$globalAdmin = '62e90394-69f5-4237-9190-012177145e10'
$privileged = @(
    $globalAdmin,
    'e8611ab8-c189-46e8-94e1-60213ab1f814', # Privileged Role Administrator
    '7be44c8a-adaf-4e2a-84d6-ab2649e08a13', # Privileged Authentication Administrator
    '194ae4cb-b126-40b2-bd5b-6091b380977d', # Security Administrator
    '29232cdf-9323-42fd-ade2-1d097af3e4de', # Exchange Administrator
    'f28a1f50-f6e7-4571-818b-6a12f2af6b6c', # SharePoint Administrator
    'fe930be7-5e62-47db-91af-98c3a49a38b1', # User Administrator
    '9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3', # Application Administrator
    '158c047a-c907-4556-b7ef-446551a6b5f7', # Cloud Application Administrator
    'c4e39bd9-1100-46d3-8c65-fb160da0071f', # Authentication Administrator
    'b1be1c3e-b65d-4f19-8427-f6fa0d97feb9', # Conditional Access Administrator
    '3a2c62db-5318-420d-8d74-23affee5d9d5', # Intune Administrator
    '8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2', # Hybrid Identity Administrator
    '729827e3-9c14-49f7-bb1b-9608f156bbb8'  # Helpdesk Administrator
)

$roles = @{}
foreach ($definition in @(Get-MgRoleManagementDirectoryRoleDefinition -All)) { $roles[[string]$definition.Id] = $definition.DisplayName }

try {
    $active = @(Get-MgRoleManagementDirectoryRoleAssignmentSchedule -All)
    $eligible = @(Get-MgRoleManagementDirectoryRoleEligibilitySchedule -All)
} catch {
    Write-Warning "Could not read PIM schedules ($($_.Exception.Message)). PIM needs Entra ID P2; use Get-AdminRoleAssignments.ps1 for active assignments."
    return
}

$principals = @{}
function Get-Principal([string]$Id) {
    if (-not $principals.ContainsKey($Id)) {
        $name = $Id; $type = 'unknown'; $guest = $false
        try {
            $object = Get-MgDirectoryObject -DirectoryObjectId $Id
            $extra = $object.AdditionalProperties
            if ($extra.ContainsKey('@odata.type')) { $type = $extra['@odata.type'] -replace '#microsoft.graph.', '' }
            if ($extra.ContainsKey('userPrincipalName')) { $name = $extra['userPrincipalName'] } elseif ($extra.ContainsKey('displayName')) { $name = $extra['displayName'] }
            if ($extra.ContainsKey('userType')) { $guest = $extra['userType'] -eq 'Guest' }
        } catch { $type = 'unresolved (deleted?)' }
        $principals[$Id] = [pscustomobject]@{ Name = $name; Type = $type; Guest = $guest }
    }
    $principals[$Id]
}

$entries = @(
    $active | ForEach-Object { [pscustomobject]@{ Schedule = $_; Kind = $(if ($_.AssignmentType -eq 'Activated') { 'Active (activated)' } else { 'Active (assigned)' }) } }
    $eligible | ForEach-Object { [pscustomobject]@{ Schedule = $_; Kind = 'Eligible' } }
)
if (-not $AllRoles) { $entries = @($entries | Where-Object { [string]$_.Schedule.RoleDefinitionId -in $privileged }) }

$now = Get-Date
$rows = foreach ($entry in $entries) {
    $schedule = $entry.Schedule
    $principal = Get-Principal ([string]$schedule.PrincipalId)
    $expiration = if ($schedule.ScheduleInfo -and $schedule.ScheduleInfo.Expiration) { $schedule.ScheduleInfo.Expiration } else { $null }
    $permanent = -not $expiration -or $expiration.Type -eq 'noExpiration'
    $ends = if ($expiration -and $expiration.EndDateTime) { $expiration.EndDateTime } else { $null }
    [pscustomobject]@{
        Status     = 'OK'
        Role       = $(if ($roles.ContainsKey([string]$schedule.RoleDefinitionId)) { $roles[[string]$schedule.RoleDefinitionId] } else { $schedule.RoleDefinitionId })
        RoleId     = [string]$schedule.RoleDefinitionId
        Principal  = $principal.Name
        Type       = $principal.Type
        Guest      = $principal.Guest
        Assignment = $entry.Kind
        Via        = $schedule.MemberType
        Permanent  = $permanent
        Ends       = $ends
        Scope      = $schedule.DirectoryScopeId
        Hint       = ''
    }
}

$permanentGlobal = @($rows | Where-Object { $_.RoleId -eq $globalAdmin -and $_.Assignment -like 'Active*' -and $_.Permanent })
foreach ($row in $rows) {
    $isPrivileged = $row.RoleId -in $privileged
    if ($row.Guest -and $isPrivileged) {
        $row.Status = 'CRITICAL'; $row.Hint = 'A guest holds an admin role: remove it unless there is a documented reason.'
    } elseif ($row.RoleId -eq $globalAdmin -and $row.Assignment -like 'Active*' -and $row.Permanent -and $permanentGlobal.Count -gt $MaxPermanentGlobalAdmins) {
        $row.Status = 'CRITICAL'; $row.Hint = "$($permanentGlobal.Count) permanent Global Administrators: keep only emergency accounts permanent and make the rest eligible in PIM."
    } elseif ($isPrivileged -and $row.Assignment -eq 'Active (assigned)' -and $row.Permanent) {
        $row.Status = 'WARN'; $row.Hint = 'Permanent admin access: convert to an eligible assignment in PIM with approval or MFA on activation.'
    } elseif ($isPrivileged -and $row.Type -eq 'servicePrincipal') {
        $row.Status = 'WARN'; $row.Hint = 'An app holds an admin role: confirm it needs it and who owns its credentials.'
    } elseif ($row.Assignment -eq 'Eligible' -and $row.Ends -and ($row.Ends - $now).TotalDays -lt 14) {
        $row.Status = 'WARN'; $row.Hint = 'Eligibility ends soon: renew it if the person still needs the role.'
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Role, Principal)

Write-Host ("{0} privileged assignment(s): {1} active, {2} eligible; {3} permanent Global Administrator(s). {4} CRITICAL, {5} WARN." -f $rows.Count,
    @($rows | Where-Object Assignment -like 'Active*').Count, @($rows | Where-Object Assignment -eq 'Eligible').Count, $permanentGlobal.Count,
    @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

$rows = @($rows | Select-Object Status, Role, Principal, Type, Guest, Assignment, Via, Permanent, Ends, Scope, Hint)
if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Privileged roles and PIM</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Privileged roles and PIM</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
