<#
.SYNOPSIS
    Finds licences you are paying for but not getting value from: disabled accounts, people who no
    longer sign in, licensed guests, and users with overlapping SKUs.

.DESCRIPTION
    Read-only. Get-LicenseUsageReport.ps1 shows how many licences of each SKU are unassigned. This
    script finds the assigned ones you could reclaim. One row per user and reason:

      Disabled account     sign-in is blocked but licences are still assigned
      Inactive             no sign-in of any kind for -Days
      Guest                a guest account holds a paid licence
      Overlap              the user has a SKU that a bigger SKU they also hold already includes
                           (for example Office 365 E3 next to Microsoft 365 E3)

    Licences that come from a group are marked, because you remove them by changing group
    membership, not on the user. Verdict is WARN for every finding: it is money, not a breach.

.PARAMETER Days
    Days without a sign-in before a licensed user counts as inactive. Default 60.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-LicenseWasteReport.ps1 -Days 45 -CsvPath .\licence-waste.csv

.EXAMPLE
    .\Get-LicenseWasteReport.ps1 | Group-Object Reason | Select-Object Name, Count

.NOTES
    Modules: Microsoft.Graph.Users, Microsoft.Graph.Identity.DirectoryManagement.
    Delegated scopes: User.Read.All, AuditLog.Read.All (sign-in activity), Organization.Read.All.
    Role: Global Reader or Reports Reader. Sign-in activity needs Microsoft Entra ID P1 or P2.
    The overlap table uses common SKU part numbers (ENTERPRISEPACK = Office 365 E3, SPE_E3 =
    Microsoft 365 E3, SPB = Microsoft 365 Business Premium and so on). It is this script's own
    list, not a Microsoft API: check add-ons and special agreements before you remove anything.
    Shared mailboxes under 50 GB do not need a licence, but their accounts look like users here.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(7, 3650)]
    [int]$Days = 60,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Users', 'Microsoft.Graph.Identity.DirectoryManagement') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'User.Read.All', 'AuditLog.Read.All', 'Organization.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

# Bigger SKU -> smaller SKUs it already includes.
$includes = @{
    SPE_E5                 = 'ENTERPRISEPREMIUM', 'ENTERPRISEPACK', 'STANDARDPACK', 'SPE_E3', 'EMS', 'EMSPREMIUM', 'AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_A', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE'
    SPE_E3                 = 'ENTERPRISEPACK', 'STANDARDPACK', 'EMS', 'AAD_PREMIUM', 'INTUNE_A', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE'
    ENTERPRISEPREMIUM      = 'ENTERPRISEPACK', 'STANDARDPACK', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE'
    ENTERPRISEPACK         = 'STANDARDPACK', 'EXCHANGESTANDARD', 'EXCHANGEENTERPRISE'
    SPB                    = 'O365_BUSINESS_PREMIUM', 'O365_BUSINESS_ESSENTIALS', 'EXCHANGESTANDARD', 'AAD_PREMIUM', 'INTUNE_A'
    O365_BUSINESS_PREMIUM  = 'O365_BUSINESS_ESSENTIALS', 'EXCHANGESTANDARD'
    EMSPREMIUM             = 'EMS', 'AAD_PREMIUM', 'AAD_PREMIUM_P2', 'INTUNE_A'
    EMS                    = 'AAD_PREMIUM', 'INTUNE_A'
}

$skuNames = @{}
foreach ($sku in @(Get-MgSubscribedSku -All)) { $skuNames[[string]$sku.SkuId] = $sku.SkuPartNumber }

$properties = 'Id', 'UserPrincipalName', 'DisplayName', 'UserType', 'AccountEnabled', 'CreatedDateTime', 'AssignedLicenses', 'LicenseAssignmentStates', 'SignInActivity'
# Filter client-side: combining an advanced licence filter with signInActivity is not reliably supported.
$users = @(Get-MgUser -All -Property $properties | Where-Object { @($_.AssignedLicenses).Count })
$now = Get-Date

$rows = foreach ($user in $users) {
    $skus = @($user.AssignedLicenses | ForEach-Object { $id = [string]$_.SkuId; if ($skuNames.ContainsKey($id)) { $skuNames[$id] } else { $id } })
    if (-not $skus.Count) { continue }
    $viaGroup = @($user.LicenseAssignmentStates | Where-Object { $_ -and $_.AssignedByGroup }).Count -gt 0
    $base = [ordered]@{ Status = 'WARN'; UserPrincipalName = $user.UserPrincipalName; DisplayName = $user.DisplayName; Skus = $skus -join ', '; ViaGroup = $viaGroup }
    $removeHint = if ($viaGroup) { 'Remove the user from the licensing group.' } else { 'Remove the licence from the user.' }

    if (-not $user.AccountEnabled) {
        [pscustomobject]($base + @{ Reason = 'Disabled account'; Detail = 'Sign-in blocked'; Hint = "If the mailbox must be kept, convert it to a shared mailbox first; then: $removeHint" })
        continue
    }
    if ($user.UserType -eq 'Guest') {
        [pscustomobject]($base + @{ Reason = 'Guest'; Detail = 'Guest account holds a paid licence'; Hint = "Guests rarely need a licence. $removeHint" })
    }

    $activity = $user.SignInActivity
    # @(...) around the if keeps a single date as an array (an if expression unrolls arrays).
    $dates = @(if ($activity) { $activity.LastSignInDateTime, $activity.LastNonInteractiveSignInDateTime, $activity.LastSuccessfulSignInDateTime | Where-Object { $_ } })
    $last = if ($dates.Count) { ($dates | Sort-Object -Descending)[0] } else { $null }
    $since = if ($last) { $last } else { $user.CreatedDateTime }
    if ($since -and ($now - $since).TotalDays -ge $Days) {
        $detail = if ($last) { "Last sign-in $([int]($now - $last).TotalDays) days ago" } else { "Never signed in; created $([int]($now - $since).TotalDays) days ago" }
        [pscustomobject]($base + @{ Reason = 'Inactive'; Detail = $detail; Hint = "Confirm with the manager. $removeHint" })
    }

    foreach ($big in @($skus | Where-Object { $includes.ContainsKey($_) })) {
        $redundant = @($skus | Where-Object { $_ -in $includes[$big] })
        if ($redundant.Count) {
            [pscustomobject]($base + @{ Reason = 'Overlap'; Detail = "$($redundant -join ', ') already included in $big"; Hint = "Remove $($redundant -join ', ') after checking no add-on depends on it." })
        }
    }
}
$rows = @($rows | Select-Object Status, UserPrincipalName, DisplayName, Reason, Detail, Skus, ViaGroup, Hint | Sort-Object Reason, UserPrincipalName)

Write-Host ("Checked {0} licensed user(s): {1} finding(s) - {2}." -f $users.Count, $rows.Count,
    (($rows | Group-Object Reason | ForEach-Object { "$($_.Name) $($_.Count)" }) -join ', '))

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Licence waste</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Licence waste</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
