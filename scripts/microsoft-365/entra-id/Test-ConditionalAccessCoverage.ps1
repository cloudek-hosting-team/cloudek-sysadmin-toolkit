<#
.SYNOPSIS
    What-if helper: shows which Conditional Access policies would apply to one user signing in to one
    app, and why the others do not.

.DESCRIPTION
    Read-only. Answers "why was this user blocked?" or "is this user covered by MFA?" without opening
    the portal. The script reads every Conditional Access policy, the user's groups and active
    directory roles, and checks each policy's assignments against the sign-in you describe:

      users     included or excluded directly, through a group (nested groups count), through an
                active directory role, or as a guest
      app       -ApplicationId against the policy's included and excluded apps
      client    -ClientAppType against the policy's client app condition
      platform  -Platform against the platform condition, if you give one

    Conditions the script cannot know (named locations, sign-in and user risk, device filters,
    insider risk) are reported as "Depends" with the condition named, never as "applies".

    Verdict per policy:
      CRITICAL  applies and blocks this sign-in
      WARN      would apply, but only if a condition the script cannot evaluate is met
      OK        applies with a grant (for example MFA), or does not apply

    For the authoritative answer on a real sign-in, open the sign-in event's Conditional Access tab
    or use the What If tool in the Entra admin centre.

.PARAMETER UserPrincipalName
    The user to evaluate.

.PARAMETER ApplicationId
    The app the user signs in to: an application (client) ID, "All" to match only policies that
    target all resources, or "Office365" to match policies that target the Office 365 app group.
    Default "All".

.PARAMETER ClientAppType
    browser, mobileAppsAndDesktopClients, exchangeActiveSync or other. Default browser.

.PARAMETER Platform
    Optional device platform: android, iOS, windows, macOS or linux.

.PARAMETER IncludeDisabled
    Also show policies that are switched off.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Test-ConditionalAccessCoverage.ps1 -UserPrincipalName user@contoso.example -ApplicationId Office365 -Platform iOS

.EXAMPLE
    .\Test-ConditionalAccessCoverage.ps1 -UserPrincipalName admin@contoso.example | Where-Object Applies -ne 'No'

.NOTES
    Modules: Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Users.
    Delegated scopes: Policy.Read.All, Directory.Read.All (to read the user's groups and active
    directory roles). Role: Global Reader or Security Reader.
    Limits: PIM-eligible roles that are not active do not count (Conditional Access only sees
    active roles). "Office365" matching is literal: a policy that lists single Office apps by ID
    is matched only if you pass that ID. External-user type conditions are treated as "any guest".
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[^@\s'']+@[^@\s'']+$')]
    [string]$UserPrincipalName,

    [ValidatePattern('^(All|Office365|[0-9a-fA-F-]{36})$')]
    [string]$ApplicationId = 'All',

    [ValidateSet('browser', 'mobileAppsAndDesktopClients', 'exchangeActiveSync', 'other')]
    [string]$ClientAppType = 'browser',

    [ValidateSet('android', 'iOS', 'windows', 'macOS', 'linux')]
    [string]$Platform,

    [switch]$IncludeDisabled,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Identity.SignIns', 'Microsoft.Graph.Users') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'Policy.Read.All', 'Directory.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$user = Get-MgUser -UserId $UserPrincipalName -Property 'Id', 'UserPrincipalName', 'UserType'
$groupIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$roleIds = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($membership in @(Get-MgUserTransitiveMemberOf -UserId $user.Id -All)) {
    $extra = $membership.AdditionalProperties
    $type = if ($extra -and $extra.ContainsKey('@odata.type')) { $extra['@odata.type'] } else { '' }
    if ($type -eq '#microsoft.graph.directoryRole' -and $extra.ContainsKey('roleTemplateId')) { [void]$roleIds.Add($extra['roleTemplateId']) }
    elseif ($type -eq '#microsoft.graph.group') { [void]$groupIds.Add($membership.Id) }
}
$isGuest = $user.UserType -eq 'Guest'
Write-Host ("{0}: {1} group(s), {2} active role(s), {3}." -f $user.UserPrincipalName, $groupIds.Count, $roleIds.Count, $(if ($isGuest) { 'guest' } else { 'member' }))

function Test-Overlap($List, $Set) { foreach ($item in @($List)) { if ($item -and $Set.Contains([string]$item)) { return $true } }; $false }

function Get-UserMatch($Users) {
    $guestMatch = { param($list, $guestsOrExternal) $isGuest -and ((@($list) -contains 'GuestsOrExternalUsers') -or $guestsOrExternal) }
    $excluded = (@($Users.ExcludeUsers) -contains $user.Id) -or (Test-Overlap $Users.ExcludeGroups $groupIds) -or
        (Test-Overlap $Users.ExcludeRoles $roleIds) -or (& $guestMatch $Users.ExcludeUsers $Users.ExcludeGuestsOrExternalUsers)
    if ($excluded) { return 'excluded' }
    $included = (@($Users.IncludeUsers) -contains 'All') -or (@($Users.IncludeUsers) -contains $user.Id) -or
        (Test-Overlap $Users.IncludeGroups $groupIds) -or (Test-Overlap $Users.IncludeRoles $roleIds) -or
        (& $guestMatch $Users.IncludeUsers $Users.IncludeGuestsOrExternalUsers)
    if ($included) { 'included' } else { 'not targeted' }
}

$policies = @(Get-MgIdentityConditionalAccessPolicy -All)
if (-not $IncludeDisabled) { $policies = @($policies | Where-Object State -ne 'disabled') }

$rows = foreach ($policy in $policies) {
    $conditions = $policy.Conditions
    $reasons = @(); $depends = @(); $applies = $true

    $userMatch = Get-UserMatch $conditions.Users
    if ($userMatch -ne 'included') { $applies = $false; $reasons += "user $userMatch" }

    $apps = $conditions.Applications
    $includeApps = @($apps.IncludeApplications)
    if (@($apps.ExcludeApplications) -contains $ApplicationId) { $applies = $false; $reasons += 'app excluded' }
    elseif (-not ($includeApps -contains 'All' -or $includeApps -contains $ApplicationId)) {
        $applies = $false
        $reasons += $(if (@($apps.IncludeUserActions).Count -or @($apps.IncludeAuthenticationContextClassReferences).Count) { 'targets a user action or authentication context' } else { 'app not targeted' })
    }

    $clientTypes = @($conditions.ClientAppTypes)
    if ($clientTypes.Count -and -not ($clientTypes -contains 'all' -or $clientTypes -contains $ClientAppType)) { $applies = $false; $reasons += "client app $ClientAppType not targeted" }

    if ($conditions.Platforms) {
        $include = @($conditions.Platforms.IncludePlatforms); $exclude = @($conditions.Platforms.ExcludePlatforms)
        if (-not $Platform) { $depends += 'device platform' }
        elseif ($exclude -contains $Platform -or -not ($include -contains 'all' -or $include -contains $Platform)) { $applies = $false; $reasons += "platform $Platform not targeted" }
    }
    if ($conditions.Locations -and @($conditions.Locations.IncludeLocations).Count) { $depends += 'location' }
    if (@($conditions.SignInRiskLevels).Count) { $depends += 'sign-in risk' }
    if (@($conditions.UserRiskLevels).Count) { $depends += 'user risk' }
    if ($conditions.Devices -and $conditions.Devices.DeviceFilter -and $conditions.Devices.DeviceFilter.Rule) { $depends += 'device filter' }

    $grant = if ($policy.GrantControls) { @($policy.GrantControls.BuiltInControls) } else { @() }
    $strength = if ($policy.GrantControls -and $policy.GrantControls.AuthenticationStrength) { $policy.GrantControls.AuthenticationStrength.DisplayName } else { $null }
    $controls = @($grant) + @($(if ($strength) { "strength: $strength" })) | Where-Object { $_ }
    if (-not @($controls).Count) { $controls = @('session controls only') }

    $result = if (-not $applies) { 'No' } elseif ($depends.Count) { 'Depends' } else { 'Yes' }
    $status = if ($result -eq 'Yes' -and $grant -contains 'block') { 'CRITICAL' } elseif ($result -eq 'Depends') { 'WARN' } else { 'OK' }
    $why = if ($result -eq 'No') { $reasons -join '; ' } elseif ($depends.Count) { "Depends on: $($depends -join ', ')" } else { 'All assignments match' }
    $hint = switch ($status) {
        'CRITICAL' { 'This policy blocks the sign-in. Check whether the user should be excluded, or the condition is wrong.' }
        'WARN' { 'Check the named conditions on a real sign-in event (Conditional Access tab).' }
        default { '' }
    }
    [pscustomobject]@{
        Status   = $status
        Policy   = $policy.DisplayName
        State    = $policy.State
        Applies  = $result
        Controls = $controls -join ', '
        Operator = $(if ($policy.GrantControls) { $policy.GrantControls.Operator } else { '' })
        Why      = $why
        Hint     = $hint
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('Yes', 'Depends', 'No').IndexOf($_.Applies) } }, Policy)

$enforced = @($rows | Where-Object { $_.Applies -eq 'Yes' -and $_.State -eq 'enabled' })
if (-not $enforced.Count) {
    Write-Warning 'No enabled policy is certain to apply to this sign-in. Unless a "Depends" policy matches, only security defaults or nothing protect it.'
} else {
    Write-Host ("{0} enabled policy(ies) apply: {1}" -f $enforced.Count, (($enforced | ForEach-Object { "$($_.Policy) [$($_.Controls)]" }) -join '; '))
}

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Conditional Access what-if</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Conditional Access what-if</h1><p>Read-only report, $(Get-Date -Format u). App: $ApplicationId, client: $ClientAppType.</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
