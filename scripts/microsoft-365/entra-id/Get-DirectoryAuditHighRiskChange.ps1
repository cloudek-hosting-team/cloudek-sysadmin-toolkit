<#
.SYNOPSIS
    Lists recent high-risk changes in the Entra ID audit log: admin role grants, app credentials and
    consents, Conditional Access edits and domain federation changes.

.DESCRIPTION
    Read-only. After a phishing incident, or just once a week, the first question is "did anyone change
    something they should not have?". The script reads the Entra ID directory audit log for the
    last -Days, keeps only the activities attackers use to keep access, and returns one row per
    event with who did it, to what, and a one-line hint.

    Verdicts:
      CRITICAL  domain federation or authentication changed; credential added to an app; admin
                consent or app role (application permission) granted; Conditional Access policy
                deleted; member added to an admin role
      WARN      other watched changes (Conditional Access added or updated, owners added to apps,
                authorization policy updated, admin password resets)

    Every event is something to confirm with the person who made it, not proof of an attack.

.PARAMETER Days
    How many days of audit log to read. Default 7. Entra ID keeps 30 days with P1/P2, 7 without.

.PARAMETER MaxEvents
    Stop reading after this many audit events (before filtering). Default 20000.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-DirectoryAuditHighRiskChange.ps1 -Days 2

.EXAMPLE
    .\Get-DirectoryAuditHighRiskChange.ps1 -Days 30 -HtmlReport .\high-risk-changes.html

.NOTES
    Module: Microsoft.Graph.Reports. Delegated scope: AuditLog.Read.All.
    Role: Reports Reader, Security Reader or Global Reader.
    Verified against the installed Graph SDK model: directoryAudit (activityDateTime,
    activityDisplayName, initiatedBy.user/app, targetResources, result). The activity names are the
    ones the Entra audit log shows; Microsoft can rename them, so a missing activity is not proof
    that nothing happened. Some names contain a dash character, so they are matched with wildcards.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 30)]
    [int]$Days = 7,

    [ValidateRange(100, 1000000)]
    [int]$MaxEvents = 20000,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.Reports } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Reports -Scope CurrentUser' }
$scopes = @('AuditLog.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

# Wildcard pattern -> verdict and hint.
$watch = [ordered]@{
    'Set domain authentication*'                         = 'CRITICAL', 'A domain was switched to or from federation: attackers use this to sign in as anyone. Confirm immediately.'
    'Set federation settings on domain*'                 = 'CRITICAL', 'Federation settings changed (signing certificate or issuer). Confirm immediately.'
    'Add service principal credentials*'                 = 'CRITICAL', 'A secret or certificate was added to an app: confirm who owns it, or remove the credential.'
    'Update application*Certificates and secrets*'       = 'CRITICAL', 'App credentials changed: confirm the change with the app owner.'
    'Consent to application*'                            = 'CRITICAL', 'Consent granted to an app: review its permissions (Get-OAuthAppPermissionRisk.ps1).'
    'Add app role assignment to service principal*'      = 'CRITICAL', 'Application permission granted: review what the app can now read or change.'
    'Add delegated permission grant*'                    = 'WARN', 'Delegated permission granted: review the app and the permissions.'
    'Delete conditional access policy*'                  = 'CRITICAL', 'A Conditional Access policy was deleted: confirm it was planned.'
    'Add member to role*'                                = 'CRITICAL', 'Someone got an admin role: confirm it was requested and approved.'
    'Add eligible member to role*'                       = 'WARN', 'Someone became eligible for an admin role in PIM: confirm it was approved.'
    'Add conditional access policy*'                     = 'WARN', 'New Conditional Access policy: check that it does not exclude more than intended.'
    'Update conditional access policy*'                  = 'WARN', 'Conditional Access policy changed: check exclusions and state.'
    'Add owner to application*'                          = 'WARN', 'An app owner was added: owners can add credentials to the app.'
    'Add owner to service principal*'                    = 'WARN', 'An owner was added to an enterprise app: owners can change it.'
    'Update authorization policy*'                       = 'WARN', 'Tenant-wide user and guest permissions changed (Get-ExternalCollaborationSettings.ps1).'
    'Reset user password*'                               = 'WARN', 'An admin reset a password: confirm the user asked for it.'
}

$since = (Get-Date).ToUniversalTime().AddDays(-$Days).ToString('yyyy-MM-ddTHH:mm:ssZ')
$events = @(Get-MgAuditLogDirectoryAudit -All -Filter "activityDateTime ge $since" | Select-Object -First $MaxEvents)
Write-Host ("Read {0} audit event(s) from the last {1} day(s){2}." -f $events.Count, $Days, $(if ($events.Count -ge $MaxEvents) { ' (stopped at -MaxEvents)' } else { '' }))

$rows = foreach ($auditEvent in $events) {
    $match = $null
    foreach ($pattern in $watch.Keys) { if ($auditEvent.ActivityDisplayName -like $pattern) { $match = $watch[$pattern]; break } }
    if (-not $match) { continue }

    $initiator = $auditEvent.InitiatedBy
    $who = if ($initiator -and $initiator.User -and $initiator.User.UserPrincipalName) { $initiator.User.UserPrincipalName }
        elseif ($initiator -and $initiator.App -and $initiator.App.DisplayName) { "app: $($initiator.App.DisplayName)" }
        else { 'unknown' }
    $targets = @($auditEvent.TargetResources | Where-Object { $_ } | ForEach-Object { if ($_.UserPrincipalName) { $_.UserPrincipalName } elseif ($_.DisplayName) { $_.DisplayName } else { $_.Id } })
    [pscustomobject]@{
        Status      = $match[0]
        When        = $auditEvent.ActivityDateTime
        Activity    = $auditEvent.ActivityDisplayName
        InitiatedBy = $who
        Target      = $targets -join '; '
        Result      = $auditEvent.Result
        Hint        = $match[1]
    }
}
$rows = @($rows | Sort-Object When -Descending)

Write-Host ("High-risk changes: {0} CRITICAL, {1} WARN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>High-risk directory changes</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>High-risk directory changes, last $Days day(s)</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
