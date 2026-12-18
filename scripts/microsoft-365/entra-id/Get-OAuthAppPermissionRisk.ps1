<#
.SYNOPSIS
    Finds apps that hold risky Microsoft Graph, Exchange Online or SharePoint permissions, through
    admin consent, user consent or application (app-only) permissions.

.DESCRIPTION
    Read-only. Consent phishing and over-permissioned integrations are a common way into Microsoft 365.
    The script reads:

      application permissions   app role assignments on the Microsoft Graph, Office 365 Exchange
                                Online and Office 365 SharePoint Online service principals
      delegated permissions     OAuth2 permission grants to the same resources, for all users
                                (admin consent) or for single users (user consent)

    and returns one row per app and permission type, with the high-risk permissions called out.

    Verdicts:
      CRITICAL  application permission on the high-risk list held by an app from another
                organisation without a verified publisher
      WARN      any other high-risk permission (application or delegated)
      OK        no high-risk permission (returned only with -IncludeAll)

    Apps published by Microsoft are skipped unless you add -IncludeMicrosoftApps.

.PARAMETER IncludeAll
    Also return apps with no high-risk permission.

.PARAMETER IncludeMicrosoftApps
    Also check apps owned by Microsoft's own tenants.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-OAuthAppPermissionRisk.ps1

.EXAMPLE
    .\Get-OAuthAppPermissionRisk.ps1 -IncludeAll -CsvPath .\app-permissions.csv

.NOTES
    Module: Microsoft.Graph.Applications, Microsoft.Graph.Identity.SignIns.
    Delegated scopes: Application.Read.All, Directory.Read.All (Directory.Read.All is the least
    privileged permission on Microsoft Learn for listing oauth2PermissionGrants).
    Role: Global Reader, Cloud Application Administrator or Security Reader.
    The high-risk list is this script's judgement, based on what each permission allows
    (read or send all mail, write to the directory, grant itself more access); edit $highRisk to
    suit your organisation. Microsoft-owned tenant IDs used to skip first-party apps:
    f8cdef31-a31e-4b4a-93e4-5f571e91255a and 72f988bf-86f1-41af-91ab-2d7cd011db47.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [switch]$IncludeAll,

    [switch]$IncludeMicrosoftApps,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Applications', 'Microsoft.Graph.Identity.SignIns') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'Application.Read.All', 'Directory.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$highRisk = @(
    'Mail.Read', 'Mail.ReadWrite', 'Mail.Send', 'MailboxSettings.ReadWrite', 'Contacts.ReadWrite', 'Calendars.ReadWrite',
    'Files.Read.All', 'Files.ReadWrite.All', 'Sites.Read.All', 'Sites.ReadWrite.All', 'Sites.Manage.All', 'Sites.FullControl.All',
    'Directory.ReadWrite.All', 'User.ReadWrite.All', 'Group.ReadWrite.All', 'GroupMember.ReadWrite.All', 'Domain.ReadWrite.All',
    'Application.ReadWrite.All', 'AppRoleAssignment.ReadWrite.All', 'RoleManagement.ReadWrite.Directory',
    'Policy.ReadWrite.ConditionalAccess', 'UserAuthenticationMethod.ReadWrite.All', 'Chat.Read.All', 'ChannelMessage.Read.All',
    'full_access_as_app', 'full_access_as_user', 'EWS.AccessAsUser.All', 'Exchange.ManageAsApp', 'Mail.ReadWrite.All', 'AllSites.FullControl'
)
$microsoftTenants = 'f8cdef31-a31e-4b4a-93e4-5f571e91255a', '72f988bf-86f1-41af-91ab-2d7cd011db47'
$resourceAppIds = @{
    '00000003-0000-0000-c000-000000000000' = 'Microsoft Graph'
    '00000002-0000-0ff1-ce00-000000000000' = 'Exchange Online'
    '00000003-0000-0ff1-ce00-000000000000' = 'SharePoint Online'
}

$clients = @{}
function Get-Client([string]$Id) {
    if (-not $clients.ContainsKey($Id)) {
        $clients[$Id] = Get-MgServicePrincipal -ServicePrincipalId $Id -Property 'Id', 'DisplayName', 'AppId', 'AppOwnerOrganizationId', 'VerifiedPublisher'
    }
    $clients[$Id]
}

$grants = [System.Collections.Generic.List[object]]::new()
foreach ($appId in $resourceAppIds.Keys) {
    $resource = Get-MgServicePrincipal -Filter "appId eq '$appId'" -Property 'Id', 'AppRoles' | Select-Object -First 1
    if (-not $resource) { continue }
    $roleNames = @{}
    foreach ($role in @($resource.AppRoles)) { $roleNames[[string]$role.Id] = $role.Value }

    foreach ($assignment in @(Get-MgServicePrincipalAppRoleAssignedTo -ServicePrincipalId $resource.Id -All)) {
        if ($assignment.PrincipalType -ne 'ServicePrincipal') { continue }
        $name = $roleNames[[string]$assignment.AppRoleId]
        if (-not $name) { $name = "role $($assignment.AppRoleId)" }
        $grants.Add([pscustomobject]@{ ClientId = $assignment.PrincipalId; Resource = $resourceAppIds[$appId]; Type = 'Application'; Consent = 'Admin'; Permission = $name })
    }
    foreach ($grant in @(Get-MgOauth2PermissionGrant -All -Filter "resourceId eq '$($resource.Id)'")) {
        $consent = if ($grant.ConsentType -eq 'AllPrincipals') { 'Admin (all users)' } else { 'User' }
        foreach ($scope in @("$($grant.Scope)" -split '\s+' | Where-Object { $_ })) {
            $grants.Add([pscustomobject]@{ ClientId = $grant.ClientId; Resource = $resourceAppIds[$appId]; Type = 'Delegated'; Consent = $consent; Permission = $scope })
        }
    }
}

$rows = foreach ($group in ($grants | Group-Object ClientId, Type)) {
    $client = Get-Client $group.Group[0].ClientId
    $isMicrosoft = $client.AppOwnerOrganizationId -and ([string]$client.AppOwnerOrganizationId -in $microsoftTenants)
    if ($isMicrosoft -and -not $IncludeMicrosoftApps) { continue }

    $type = $group.Group[0].Type
    $permissions = @($group.Group | ForEach-Object { "$($_.Resource): $($_.Permission)" } | Sort-Object -Unique)
    $risky = @($group.Group | Where-Object { $_.Permission -in $highRisk } | ForEach-Object Permission | Sort-Object -Unique)
    $userConsents = @($group.Group | Where-Object Consent -eq 'User').Count
    $publisher = if ($client.VerifiedPublisher -and $client.VerifiedPublisher.DisplayName) { $client.VerifiedPublisher.DisplayName } else { '' }
    $external = $client.AppOwnerOrganizationId -and $context -and ([string]$client.AppOwnerOrganizationId -ne [string]$context.TenantId)

    $status = 'OK'; $hint = ''
    if ($risky.Count) {
        $status = 'WARN'
        $hint = 'Confirm the app is still needed and who owns it; remove permissions it does not use.'
        if ($type -eq 'Application' -and $external -and -not $publisher) {
            $status = 'CRITICAL'
            $hint = 'Unverified third-party app with app-only access to sensitive data: confirm it with the business owner today, or disable the service principal.'
        } elseif ($type -eq 'Delegated' -and $userConsents) {
            $hint = 'Users consented to high-risk access: review the app, then restrict user consent to verified publishers and low-risk permissions.'
        }
    }
    if ($status -eq 'OK' -and -not $IncludeAll) { continue }

    [pscustomobject]@{
        Status            = $status
        App               = $client.DisplayName
        AppId             = $client.AppId
        VerifiedPublisher = $publisher
        ThirdParty        = [bool]$external
        Type              = $type
        Consent           = (($group.Group | ForEach-Object Consent | Sort-Object -Unique) -join ', ')
        HighRisk          = $risky -join ', '
        Permissions       = $permissions -join '; '
        Hint              = $hint
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, App)

Write-Host ("{0} permission entries checked: {1} CRITICAL, {2} WARN." -f $grants.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>App permission risk</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>App permission risk</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
