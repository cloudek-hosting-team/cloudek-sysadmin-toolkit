<#
.SYNOPSIS
    Audit log search helper: ready-made searches of the Microsoft 365 unified audit log (inbox rules,
    mailbox permissions, sharing, file deletions, downloads, sign-ins, admin roles) with the
    JSON details turned into readable columns.

.DESCRIPTION
    Read-only. Search-UnifiedAuditLog is powerful but awkward: you need the right operation names,
    paging past 5,000 results, and the useful fields are buried in the AuditData JSON. This script
    does that for you. Pick a -Scenario (or give your own -Operations), optionally a user, and a
    time window; it pages through up to -MaxResults records and returns one flat row per event.

      InboxRules           New-InboxRule, Set-InboxRule, Remove-InboxRule, UpdateInboxRules
      MailboxPermissions   Add-MailboxPermission, Remove-MailboxPermission, Add-RecipientPermission,
                           Remove-RecipientPermission
      Forwarding           Set-Mailbox, New-TransportRule, Set-TransportRule
      Sharing              SharingSet, AnonymousLinkCreated, AnonymousLinkUsed, CompanyLinkCreated,
                           SharingInvitationCreated, AddedToSecureLink
      FileDeletion         FileDeleted, FileRecycled, FileDeletedFirstStageRecycleBin,
                           FileDeletedSecondStageRecycleBin
      Downloads            FileDownloaded, FileSyncDownloadedFull
      SignIns              UserLoggedIn, UserLoginFailed
      AdminRoles           Add member to role., Remove member from role.

    Verdicts:
      CRITICAL  a user with -BulkThreshold or more events of this search in the window (mass
                deletion or download, a flood of failed sign-ins)
      WARN      an event that changes access or exposure (anonymous links, new inbox rules,
                failed sign-ins, permission and role changes, forwarding changes)
      OK        other events

.PARAMETER Scenario
    One of the scenarios above. Ignored if -Operations is given.

.PARAMETER Operations
    Your own list of audit operation names.

.PARAMETER UserIds
    Only events by these users (UPNs).

.PARAMETER Days
    How many days back to search. Default 7. Audit (Standard) keeps 180 days.

.PARAMETER MaxResults
    Stop after this many records. Default 5000, maximum 50000.

.PARAMETER BulkThreshold
    Events by one user before their rows are CRITICAL. Default 100.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Search-M365AuditLog.ps1 -Scenario InboxRules -Days 30

.EXAMPLE
    .\Search-M365AuditLog.ps1 -Scenario FileDeletion -UserIds leaver@contoso.example -Days 14 -CsvPath .\deletions.csv

.EXAMPLE
    .\Search-M365AuditLog.ps1 -Operations MailItemsAccessed -UserIds user@contoso.example -Days 2

.NOTES
    Module: ExchangeOnlineManagement 3.x (Search-UnifiedAuditLog, Get-AdminAuditLogConfig).
    Role: View-Only Audit Logs or Audit Logs (Exchange), or Global Reader with audit access.
    Verified against Microsoft Learn: Search-UnifiedAuditLog parameters StartDate, EndDate, UserIds,
    Operations, ResultSize (max 5000), SessionId and SessionCommand ReturnLargeSet (pages up to
    50,000 unsorted records). The AuditData field names (CreationTime, Operation, UserId, ClientIP,
    Workload, ObjectId, ResultStatus) vary by workload; missing ones show blank.
    Operation names are the documented audit activity names; MailItemsAccessed needs Audit Premium.
    Searches can take minutes, and events can take up to a few hours to appear.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
    Output contains user names and IP addresses: keep it private and never commit it.
#>
[CmdletBinding(DefaultParameterSetName = 'Scenario')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Scenario')]
    [ValidateSet('InboxRules', 'MailboxPermissions', 'Forwarding', 'Sharing', 'FileDeletion', 'Downloads', 'SignIns', 'AdminRoles')]
    [string]$Scenario,

    [Parameter(Mandatory, ParameterSetName = 'Operations')]
    [string[]]$Operations,

    [string[]]$UserIds,

    [ValidateRange(1, 180)]
    [int]$Days = 7,

    [ValidateRange(1, 50000)]
    [int]$MaxResults = 5000,

    [ValidateRange(2, 100000)]
    [int]$BulkThreshold = 100,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$scenarios = @{
    InboxRules         = 'New-InboxRule', 'Set-InboxRule', 'Remove-InboxRule', 'UpdateInboxRules'
    MailboxPermissions = 'Add-MailboxPermission', 'Remove-MailboxPermission', 'Add-RecipientPermission', 'Remove-RecipientPermission'
    Forwarding         = 'Set-Mailbox', 'New-TransportRule', 'Set-TransportRule'
    Sharing            = 'SharingSet', 'AnonymousLinkCreated', 'AnonymousLinkUsed', 'CompanyLinkCreated', 'SharingInvitationCreated', 'AddedToSecureLink'
    FileDeletion       = 'FileDeleted', 'FileRecycled', 'FileDeletedFirstStageRecycleBin', 'FileDeletedSecondStageRecycleBin'
    Downloads          = 'FileDownloaded', 'FileSyncDownloadedFull'
    SignIns            = 'UserLoggedIn', 'UserLoginFailed'
    AdminRoles         = 'Add member to role.', 'Remove member from role.'
}
$sensitive = 'New-InboxRule', 'Set-InboxRule', 'UpdateInboxRules', 'Add-MailboxPermission', 'Add-RecipientPermission', 'Set-Mailbox', 'New-TransportRule',
    'Set-TransportRule', 'AnonymousLinkCreated', 'AnonymousLinkUsed', 'SharingInvitationCreated', 'UserLoginFailed', 'Add member to role.'
$operationList = if ($PSCmdlet.ParameterSetName -eq 'Operations') { $Operations } else { $scenarios[$Scenario] }

try {
    $config = Get-AdminAuditLogConfig
    if ($config.PSObject.Properties['UnifiedAuditLogIngestionEnabled'] -and -not $config.UnifiedAuditLogIngestionEnabled) {
        Write-Warning 'Unified audit log ingestion is OFF: the search will be empty. Turn auditing on in the Purview portal (an admin change, not done by this script).'
    }
} catch { Write-Verbose "Could not read the audit configuration: $($_.Exception.Message)" }

$end = (Get-Date).ToUniversalTime()
$query = @{ StartDate = $end.AddDays(-$Days); EndDate = $end; Operations = $operationList; SessionId = [guid]::NewGuid().ToString(); SessionCommand = 'ReturnLargeSet'; ResultSize = 5000 }
if ($UserIds) { $query.UserIds = $UserIds }

$records = [System.Collections.Generic.List[object]]::new()
$seen = [System.Collections.Generic.HashSet[string]]::new()
do {
    $page = @(Search-UnifiedAuditLog @query)
    foreach ($record in $page) {
        $key = if ($record.PSObject.Properties['Identity']) { "$($record.Identity)" } else { [guid]::NewGuid().ToString() }
        if ($seen.Add($key)) { $records.Add($record) }
    }
} while ($page.Count -ge 5000 -and $records.Count -lt $MaxResults)
if ($records.Count -ge $MaxResults) { Write-Warning "Stopped at -MaxResults $MaxResults; narrow the search to see everything." }
Write-Host "Found $($records.Count) audit record(s) for: $($operationList -join ', ')."

function Get-Field($Data, [string[]]$Names) {
    foreach ($name in $Names) { if ($Data -and $Data.PSObject.Properties[$name]) { return $Data.$name } }
    ''
}

$events = foreach ($record in @($records | Select-Object -First $MaxResults)) {
    $data = $null
    try { $data = "$($record.AuditData)" | ConvertFrom-Json } catch { $data = $null }
    [pscustomobject]@{
        Status    = $(if ("$($record.Operations)" -in $sensitive) { 'WARN' } else { 'OK' })
        When      = $record.CreationDate
        User      = $record.UserIds
        Operation = $record.Operations
        Workload  = Get-Field $data 'Workload'
        Object    = Get-Field $data 'ObjectId', 'SourceFileName'
        ClientIP  = Get-Field $data 'ClientIP', 'ClientIPAddress'
        Result    = Get-Field $data 'ResultStatus'
        Hint      = ''
    }
}
$events = @($events)

foreach ($group in ($events | Group-Object User | Where-Object Count -ge $BulkThreshold)) {
    foreach ($auditEvent in $group.Group) {
        $auditEvent.Status = 'CRITICAL'
        $auditEvent.Hint = "$($group.Count) events by this user in $Days day(s): confirm it was expected (mass deletion, download or sign-in failures)."
    }
}
foreach ($auditEvent in @($events | Where-Object { $_.Status -eq 'WARN' -and -not $_.Hint })) {
    $auditEvent.Hint = 'Confirm the change with the user who made it.'
}
$rows = @($events | Sort-Object When -Descending)

Write-Host ("{0} CRITICAL, {1} WARN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Audit log search</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Audit log search, last $Days day(s)</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
