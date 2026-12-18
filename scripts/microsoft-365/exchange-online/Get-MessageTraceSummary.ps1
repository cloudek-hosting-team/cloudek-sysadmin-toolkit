<#
.SYNOPSIS
    Message trace helper: answers "did my email arrive?" with a plain-English status per message,
    and the delivery events for messages that failed or were held.

.DESCRIPTION
    Read-only. Wraps Get-MessageTraceV2 (the replacement for Get-MessageTrace) so a help desk can
    search by sender, recipient and subject over up to 90 days without hitting the 10-day-per-query
    limit: longer ranges are split into 10-day windows. Each message gets a verdict and a meaning:

      OK        Delivered, or Expanded (sent to a group that was expanded to its members)
      WARN      FilteredAsSpam, Quarantined, Pending or GettingStatus
      CRITICAL  Failed

    With -IncludeDetail, every message that is not OK also gets its delivery events (for example
    FAIL with the bounce reason) from Get-MessageTraceDetailV2.

.PARAMETER SenderAddress
    Filter by sender address.

.PARAMETER RecipientAddress
    Filter by recipient address.

.PARAMETER Subject
    Filter by subject text (contains).

.PARAMETER Days
    How many days back to search. Default 2, maximum 90.

.PARAMETER ResultSize
    Maximum messages per 10-day window. Default 1000, maximum 5000.

.PARAMETER IncludeDetail
    Add delivery events for messages that were not delivered.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-MessageTraceSummary.ps1 -RecipientAddress user@contoso.example -Days 3 -IncludeDetail

.EXAMPLE
    .\Get-MessageTraceSummary.ps1 -SenderAddress partner@fabrikam.example -Subject invoice -Days 14

.NOTES
    Module: ExchangeOnlineManagement 3.7 or later (Get-MessageTraceV2, Get-MessageTraceDetailV2).
    Role: Message Tracking, View-Only Organization Management, Security Reader or Global Reader.
    Verified against Microsoft Learn: Get-MessageTraceV2 parameters (SenderAddress,
    RecipientAddress, StartDate, EndDate, Subject, SubjectFilterType, ResultSize max 5000), the
    10-day-per-query and 90-day limits, status values, and the throttle of 100 queries per five
    minutes; Get-MessageTraceDetailV2 needs MessageTraceId and RecipientAddress.
    Not verified on Learn: the output property names (Received, SenderAddress, RecipientAddress,
    Subject, Status, MessageTraceId, FromIP; Date, Event, Action, Detail on the detail cmdlet).
    They match the long-standing Get-MessageTrace output.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
    Output contains addresses and subjects: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [string]$SenderAddress,

    [string]$RecipientAddress,

    [string]$Subject,

    [ValidateRange(1, 90)]
    [int]$Days = 2,

    [ValidateRange(1, 5000)]
    [int]$ResultSize = 1000,

    [switch]$IncludeDetail,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$meanings = @{
    Delivered      = 'OK', 'Delivered to the recipient mailbox.', ''
    Expanded       = 'OK', 'Sent to a distribution group, which was expanded to its members.', 'Trace the members to see each delivery.'
    FilteredAsSpam = 'WARN', 'Marked as spam (usually delivered to Junk Email).', 'Ask the recipient to check Junk Email; review the sender''s SPF, DKIM and DMARC.'
    Quarantined    = 'WARN', 'Held in quarantine and not delivered.', 'Review it in the Defender portal quarantine and release it if it is safe.'
    Pending        = 'WARN', 'Delivery is being retried (the receiving server was busy or unreachable).', 'Wait; if it stays pending for hours, check the receiving domain''s MX and mail server.'
    GettingStatus  = 'WARN', 'The trace is still collecting the status.', 'Search again in a few minutes.'
    Failed         = 'CRITICAL', 'Delivery failed; the sender got a bounce (NDR).', 'Run with -IncludeDetail and read the FAIL event for the reason.'
}

$end = (Get-Date).ToUniversalTime()
$start = $end.AddDays(-$Days)
$messages = [System.Collections.Generic.List[object]]::new()
$windowEnd = $end
while ($windowEnd -gt $start) {
    $windowStart = if ($windowEnd.AddDays(-10) -gt $start) { $windowEnd.AddDays(-10) } else { $start }
    $query = @{ StartDate = $windowStart; EndDate = $windowEnd; ResultSize = $ResultSize }
    if ($SenderAddress) { $query.SenderAddress = $SenderAddress }
    if ($RecipientAddress) { $query.RecipientAddress = $RecipientAddress }
    if ($Subject) { $query.Subject = $Subject; $query.SubjectFilterType = 'Contains' }
    $batch = @(Get-MessageTraceV2 @query)
    if ($batch.Count -ge $ResultSize) { Write-Warning "The window ending $($windowEnd.ToString('u')) hit -ResultSize $ResultSize; narrow the search to see everything." }
    foreach ($message in $batch) { $messages.Add($message) }
    $windowEnd = $windowStart
}
Write-Host "Found $($messages.Count) message(s) in the last $Days day(s)."

$rows = foreach ($message in $messages) {
    $state = "$($message.Status)"
    $info = if ($meanings.ContainsKey($state)) { $meanings[$state] } else { @('WARN', "Status '$state'.", 'Check the message in the Exchange admin centre message trace.') }
    $events = ''
    if ($IncludeDetail -and $info[0] -ne 'OK') {
        try {
            $events = (@(Get-MessageTraceDetailV2 -MessageTraceId $message.MessageTraceId -RecipientAddress $message.RecipientAddress) |
                    ForEach-Object { "$($_.Date) $($_.Event): $($_.Detail)" }) -join ' | '
        } catch { $events = "Detail not available: $($_.Exception.Message)" }
    }
    [pscustomobject]@{
        Status    = $info[0]
        Received  = $message.Received
        Sender    = $message.SenderAddress
        Recipient = $message.RecipientAddress
        Subject   = $message.Subject
        Trace     = $state
        Meaning   = $info[1]
        Events    = $events
        Hint      = $info[2]
    }
}
$rows = @($rows | Sort-Object Received -Descending)

Write-Host (($rows | Group-Object Trace | ForEach-Object { "$($_.Name): $($_.Count)" }) -join ', ')

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains addresses)" }
if ($HtmlReport) {
    $head = '<title>Message trace</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Message trace, last $Days day(s)</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
