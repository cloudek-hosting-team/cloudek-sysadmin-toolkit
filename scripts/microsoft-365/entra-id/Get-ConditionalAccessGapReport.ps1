<#
.SYNOPSIS
    Checks Conditional Access against a short baseline and reports the gaps: MFA for everyone, legacy
    authentication blocked, admins protected, risk policies, device policies, device code flow and
    emergency access exclusions.

.DESCRIPTION
    Read-only. Get-ConditionalAccessSummary.ps1 lists the policies you have. This script asks what is
    missing. Each baseline check returns one row with OK, WARN or CRITICAL, the policies that
    satisfy it and a one-line fix. Only policies in the "enabled" state count as protection;
    report-only policies are named in the detail so you can see what is close.

    If no policy is enabled, the script also reports whether security defaults are on.

    The baseline is a practical minimum taken from Microsoft's Conditional Access templates; it is
    not a full assessment. A policy that targets a group (not "All users") is shown as partial.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-ConditionalAccessGapReport.ps1

.EXAMPLE
    .\Get-ConditionalAccessGapReport.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Module: Microsoft.Graph.Identity.SignIns. Delegated scope: Policy.Read.All.
    Role: Security Reader, Conditional Access Administrator or Global Reader.
    Conditional Access needs Microsoft Entra ID P1; risk conditions need P2.
    Verified against the installed Graph SDK model: conditionalAccessPolicy conditions
    (users, applications, clientAppTypes, signInRiskLevels, userRiskLevels, authenticationFlows)
    and grantControls (builtInControls, authenticationStrength).
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Identity.SignIns } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Identity.SignIns -Scope CurrentUser' }
$scopes = @('Policy.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$globalAdminRole = '62e90394-69f5-4237-9190-012177145e10'
$policies = @(Get-MgIdentityConditionalAccessPolicy -All)

function Get-Grant($Policy) { if ($Policy.GrantControls) { @($Policy.GrantControls.BuiltInControls) } else { @() } }
function Test-Mfa($Policy) {
    (Get-Grant $Policy) -contains 'mfa' -or ($Policy.GrantControls -and $Policy.GrantControls.AuthenticationStrength -and $Policy.GrantControls.AuthenticationStrength.Id)
}
function Test-Block($Policy) { (Get-Grant $Policy) -contains 'block' }
function Test-AllUser($Policy) { @($Policy.Conditions.Users.IncludeUsers) -contains 'All' }
function Test-AllApp($Policy) { @($Policy.Conditions.Applications.IncludeApplications) -contains 'All' }
function Get-ExclusionCount($Policy) {
    $users = $Policy.Conditions.Users
    @($users.ExcludeUsers).Count + @($users.ExcludeGroups).Count
}
function Format-Name($List) { if (@($List).Count) { (@($List) | ForEach-Object DisplayName) -join '; ' } else { '' } }

# Return a verdict row. $Enabled and $ReportOnly are the policies that satisfy the check.
function Get-CheckRow([string]$Check, $Enabled, $ReportOnly, [string]$MissingStatus, [string]$Hint, [string]$Note = '') {
    $enabledList = @($Enabled | Where-Object { $_ })
    $reportList = @($ReportOnly | Where-Object { $_ })
    $status = if ($enabledList.Count) { 'OK' } else { $MissingStatus }
    $detail = if ($enabledList.Count) { "Enforced by: $(Format-Name $enabledList)" }
        elseif ($reportList.Count) { "Only in report-only: $(Format-Name $reportList)" }
        else { 'No policy found' }
    if ($Note) { $detail = "$detail. $Note" }
    [pscustomobject]@{ Status = $status; Check = $Check; Detail = $detail; Hint = $(if ($status -eq 'OK') { '' } else { $Hint }) }
}

$enabled = @($policies | Where-Object State -eq 'enabled')
$reportOnly = @($policies | Where-Object State -eq 'enabledForReportingButNotEnforced')

$rows = [System.Collections.Generic.List[object]]::new()

if (-not $enabled.Count) {
    $defaults = Get-MgPolicyIdentitySecurityDefaultEnforcementPolicy
    $status = if ($defaults.IsEnabled) { 'WARN' } else { 'CRITICAL' }
    $detail = if ($defaults.IsEnabled) { 'No enabled Conditional Access policy; security defaults are on.' } else { 'No enabled Conditional Access policy and security defaults are off: nothing enforces MFA.' }
    $rows.Add([pscustomobject]@{ Status = $status; Check = 'Any protection enabled'; Detail = $detail
            Hint = 'Turn on security defaults now, or build Conditional Access policies (Entra ID P1) and then turn defaults off.' })
}

$isMfaAll = { param($p) (Test-AllUser $p) -and (Test-AllApp $p) -and (Test-Mfa $p) }
$rows.Add((Get-CheckRow 'MFA required for all users and all apps' ($enabled | Where-Object { & $isMfaAll $_ }) ($reportOnly | Where-Object { & $isMfaAll $_ }) 'CRITICAL' `
            'Create a policy: All users, All resources, grant "Require MFA" (exclude only emergency access accounts).'))

$isLegacyBlock = { param($p) (Test-AllUser $p) -and (Test-Block $p) -and (@($p.Conditions.ClientAppTypes) -contains 'exchangeActiveSync') -and (@($p.Conditions.ClientAppTypes) -contains 'other') }
$rows.Add((Get-CheckRow 'Legacy authentication blocked' ($enabled | Where-Object { & $isLegacyBlock $_ }) ($reportOnly | Where-Object { & $isLegacyBlock $_ }) 'CRITICAL' `
            'Create a policy: All users, client apps "Exchange ActiveSync" and "Other clients", grant "Block access".'))

$isAdminMfa = { param($p) (@($p.Conditions.Users.IncludeRoles) -contains $globalAdminRole -and (Test-Mfa $p)) -or (& $isMfaAll $p) }
$rows.Add((Get-CheckRow 'MFA required for Global Administrators' ($enabled | Where-Object { & $isAdminMfa $_ }) ($reportOnly | Where-Object { & $isAdminMfa $_ }) 'CRITICAL' `
            'Create a policy that targets admin directory roles (at least Global Administrator) and requires MFA.'))

$isAdminStrength = { param($p) @($p.Conditions.Users.IncludeRoles).Count -and $p.GrantControls -and $p.GrantControls.AuthenticationStrength -and $p.GrantControls.AuthenticationStrength.Id }
$rows.Add((Get-CheckRow 'Authentication strength for admin roles' ($enabled | Where-Object { & $isAdminStrength $_ }) ($reportOnly | Where-Object { & $isAdminStrength $_ }) 'WARN' `
            'Require the "Phishing-resistant MFA" authentication strength for admin roles.'))

$isRisk = { param($p) @($p.Conditions.SignInRiskLevels).Count -or @($p.Conditions.UserRiskLevels).Count }
$rows.Add((Get-CheckRow 'Sign-in or user risk policy' ($enabled | Where-Object { & $isRisk $_ }) ($reportOnly | Where-Object { & $isRisk $_ }) 'WARN' `
            'With Entra ID P2, require MFA for medium/high sign-in risk and a secure password change for high user risk.'))

$isDevice = { param($p) $g = Get-Grant $p; $g -contains 'compliantDevice' -or $g -contains 'domainJoinedDevice' }
$rows.Add((Get-CheckRow 'Compliant or hybrid-joined device required somewhere' ($enabled | Where-Object { & $isDevice $_ }) ($reportOnly | Where-Object { & $isDevice $_ }) 'WARN' `
            'Require a compliant or hybrid-joined device at least for admins and for sensitive apps.'))

$isDeviceCode = { param($p) (Test-Block $p) -and $p.Conditions.AuthenticationFlows -and ("$($p.Conditions.AuthenticationFlows.TransferMethods)" -match 'deviceCodeFlow') }
$rows.Add((Get-CheckRow 'Device code flow blocked' ($enabled | Where-Object { & $isDeviceCode $_ }) ($reportOnly | Where-Object { & $isDeviceCode $_ }) 'WARN' `
            'Block the device code flow (Conditions > Authentication flows) for everyone who does not need it; it is used in phishing.'))

# Emergency access: the broad MFA and block policies should exclude at least one account, and not many.
$broad = @($enabled | Where-Object { (Test-AllUser $_) -and ((Test-Mfa $_) -or (Test-Block $_)) })
if ($broad.Count) {
    $noExclusion = @($broad | Where-Object { (Get-ExclusionCount $_) -eq 0 })
    $manyExclusions = @($broad | Where-Object { (Get-ExclusionCount $_) -gt 5 })
    $parts = @(); $hints = @()
    if ($noExclusion.Count) {
        $parts += "No exclusion in: $(Format-Name $noExclusion)"
        $hints += 'Exclude one or two cloud-only emergency access accounts so a mistake cannot lock every admin out.'
    }
    if ($manyExclusions.Count) {
        $parts += "More than five exclusions in: $(Format-Name $manyExclusions)"
        $hints += 'Review exclusions: each excluded user or group bypasses the policy.'
    }
    $status = if ($parts.Count) { 'WARN' } else { 'OK' }
    $detail = if ($parts.Count) { $parts -join '. ' } else { 'Every broad MFA or block policy excludes at least one account or group, and no more than five.' }
    $rows.Add([pscustomobject]@{ Status = $status; Check = 'Emergency access and exclusions'; Detail = $detail; Hint = $hints -join ' ' })
}

if ($reportOnly.Count) {
    $rows.Add([pscustomobject]@{ Status = 'WARN'; Check = 'Policies left in report-only'; Detail = "$($reportOnly.Count): $(Format-Name $reportOnly)"
            Hint = 'Check the report-only results in the sign-in logs, then turn each policy on or delete it.' })
}

Write-Host ("{0} policies ({1} enabled, {2} report-only). {3} CRITICAL, {4} WARN." -f $policies.Count, $enabled.Count, $reportOnly.Count,
    @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Conditional Access gaps</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Conditional Access gaps</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
