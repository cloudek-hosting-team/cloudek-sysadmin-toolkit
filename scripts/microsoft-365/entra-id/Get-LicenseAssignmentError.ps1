<#
.SYNOPSIS
    Finds users whose licences failed to apply (mostly group-based licensing errors) and users with
    no usage location, and explains each error.

.DESCRIPTION
    Read-only. When group-based licensing cannot give a user a licence, the user silently has no
    mailbox or Teams. The script reads every user's licence assignment states and returns one row
    per failed assignment with the SKU name, the group it came from, the error in plain English and
    what to do. It also lists the groups Entra ID marks as having members with licence errors, and
    licensed users with no usage location.

    Verdicts:
      CRITICAL  the licence is not applied (state Error)
      WARN      applied with an error (state ActiveWithError), or no usage location set
                on a licensed user

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-LicenseAssignmentError.ps1

.EXAMPLE
    .\Get-LicenseAssignmentError.ps1 -CsvPath .\licence-errors.csv

.NOTES
    Modules: Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.DirectoryManagement.
    Delegated scopes: User.Read.All, Group.Read.All, Organization.Read.All (for SKU names).
    Role: Global Reader, User Administrator or License Administrator.
    Verified against Microsoft Learn: licenseAssignmentState properties, state values (Active,
    ActiveWithError, Disabled, Error) and error values (CountViolation, MutuallyExclusiveViolation,
    DependencyViolation, ProhibitedInUsageLocationViolation, UniquenessViolation, Other).
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups', 'Microsoft.Graph.Identity.DirectoryManagement') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'User.Read.All', 'Group.Read.All', 'Organization.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$explain = @{
    CountViolation                     = 'Not enough licences left for this SKU.', 'Buy more licences or remove them from users who no longer need them.'
    MutuallyExclusiveViolation         = 'The user has another licence whose service plans conflict with this one.', 'Remove the conflicting licence or disable the clashing service plan.'
    DependencyViolation                = 'A service plan needs another plan that is missing or disabled.', 'Enable the required plan, or assign the base licence first.'
    ProhibitedInUsageLocationViolation = 'This licence cannot be used in the user''s usage location.', 'Correct the usage location or use a SKU sold in that country.'
    UniquenessViolation                = 'Another object already uses a unique value (often a proxy address) the service needs.', 'Find the duplicate address with Get-EXORecipient and fix it.'
    Other                              = 'An error not covered by the other categories.', 'Open the user in the Entra admin centre, Licenses, to see the full message, then reprocess.'
}

$skuNames = @{}
foreach ($sku in @(Get-MgSubscribedSku -All)) { $skuNames[[string]$sku.SkuId] = $sku.SkuPartNumber }
$groupNames = @{}
$errorGroups = @(Get-MgGroup -All -Filter 'hasMembersWithLicenseErrors eq true' -Property 'Id', 'DisplayName')
foreach ($group in $errorGroups) { $groupNames[[string]$group.Id] = $group.DisplayName }

$users = @(Get-MgUser -All -Property 'Id', 'UserPrincipalName', 'DisplayName', 'UsageLocation', 'AssignedLicenses', 'LicenseAssignmentStates')
$rows = foreach ($user in $users) {
    foreach ($state in @($user.LicenseAssignmentStates | Where-Object { $_ -and $_.State -in 'Error', 'ActiveWithError' })) {
        $code = if ($state.Error) { [string]$state.Error } else { 'Other' }
        $text = if ($explain.ContainsKey($code)) { $explain[$code] } else { $explain['Other'] }
        $groupId = [string]$state.AssignedByGroup
        $source = if (-not $groupId) { 'Direct' } elseif ($groupNames.ContainsKey($groupId)) { "Group: $($groupNames[$groupId])" } else { "Group: $groupId" }
        [pscustomobject]@{
            Status            = $(if ($state.State -eq 'Error') { 'CRITICAL' } else { 'WARN' })
            UserPrincipalName = $user.UserPrincipalName
            Sku               = $(if ($skuNames.ContainsKey([string]$state.SkuId)) { $skuNames[[string]$state.SkuId] } else { [string]$state.SkuId })
            AssignedBy        = $source
            State             = $state.State
            Error             = $code
            Meaning           = $text[0]
            Hint              = $text[1]
        }
    }
    if (@($user.AssignedLicenses).Count -and -not $user.UsageLocation) {
        [pscustomobject]@{
            Status = 'WARN'; UserPrincipalName = $user.UserPrincipalName; Sku = ''; AssignedBy = ''; State = ''; Error = 'NoUsageLocation'
            Meaning = 'Licensed user with no usage location; some services will not provision.'
            Hint    = 'Set the usage location on the user (or the tenant default) to the country where they work.'
        }
    }
}
$rows = @($rows | Sort-Object @{ Expression = { $_.Status -eq 'CRITICAL' }; Descending = $true }, Error, UserPrincipalName)

Write-Host ("Checked {0} user(s): {1} CRITICAL, {2} WARN. Groups flagged with licence errors: {3}{4}" -f $users.Count,
    @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count, $errorGroups.Count,
    $(if ($errorGroups.Count) { " ($((($errorGroups | ForEach-Object DisplayName) -join '; ')))" } else { '' }))

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Licence assignment errors</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Licence assignment errors</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
