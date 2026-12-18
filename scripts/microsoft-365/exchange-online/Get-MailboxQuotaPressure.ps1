<#
.SYNOPSIS
    Finds mailboxes close to their quota before users get "mailbox full" and mail starts bouncing.

.DESCRIPTION
    Read-only. Reads each mailbox's current size from Exchange Online (not the two-day-old usage
    report) and compares it with the mailbox's own Prohibit Send quota. With -IncludeArchive it
    also checks archive mailboxes against their archive quota.

    Verdicts:
      CRITICAL  at or above -CriticalPercent of the quota (sending is about to stop)
      WARN      at or above -WarnPercent
      OK        below -WarnPercent (returned only with -IncludeAll)
    A mailbox whose size cannot be read is returned as UNKNOWN, never as OK.

.PARAMETER WarnPercent
    Percent of quota for WARN. Default 80.

.PARAMETER CriticalPercent
    Percent of quota for CRITICAL. Default 95.

.PARAMETER IncludeArchive
    Also check archive mailboxes. Slower: one more call per mailbox with an archive.

.PARAMETER IncludeAll
    Return every mailbox, not only those under pressure.

.PARAMETER MaxMailboxes
    Check only the first N mailboxes. Default 0 (all).

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-MailboxQuotaPressure.ps1

.EXAMPLE
    .\Get-MailboxQuotaPressure.ps1 -WarnPercent 70 -IncludeArchive -CsvPath .\quota.csv

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-EXOMailbox, Get-EXOMailboxStatistics).
    Role: View-Only Recipients or Global Reader is enough.
    Sizes arrive as text such as "49.5 GB (53,150,220,288 bytes)"; the script reads the byte count
    in brackets. A quota of "Unlimited" is reported as no quota.
    Speed: one statistics call per mailbox, roughly 1,000 mailboxes in 10-15 minutes.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
    Output contains mailbox names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 100)]
    [int]$WarnPercent = 80,

    [ValidateRange(1, 100)]
    [int]$CriticalPercent = 95,

    [switch]$IncludeArchive,

    [switch]$IncludeAll,

    [ValidateRange(0, 1000000)]
    [int]$MaxMailboxes = 0,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

function ConvertTo-Byte($Value) {
    if ($null -eq $Value) { return $null }
    $text = "$Value"
    if ($text -match 'Unlimited') { return $null }
    if ($text -match '\(([\d,\.\s]+) bytes\)') { return [double]($Matches[1] -replace '[^\d]', '') }
    if ($text -match '^\d+$') { return [double]$text }
    $null
}

function Get-Verdict([double]$Percent, [int]$Warn, [int]$Critical) {
    if ($Percent -ge $Critical) { 'CRITICAL' } elseif ($Percent -ge $Warn) { 'WARN' } else { 'OK' }
}

$mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox -Properties ProhibitSendQuota, ProhibitSendReceiveQuota, ArchiveStatus, ArchiveQuota)
if ($MaxMailboxes -gt 0) { $mailboxes = @($mailboxes | Select-Object -First $MaxMailboxes) }
if (-not $mailboxes.Count) { Write-Warning 'No mailboxes were returned, so nothing was checked. Check your role and the tenant you signed in to.' }
else { Write-Host "Checking $($mailboxes.Count) mailbox(es)." }

$rows = foreach ($mailbox in $mailboxes) {
    $targets = @([pscustomobject]@{ Part = 'Primary'; Archive = $false; Quota = ConvertTo-Byte $mailbox.ProhibitSendQuota })
    if ($IncludeArchive -and "$($mailbox.ArchiveStatus)" -eq 'Active') { $targets += [pscustomobject]@{ Part = 'Archive'; Archive = $true; Quota = ConvertTo-Byte $mailbox.ArchiveQuota } }
    foreach ($target in $targets) {
        $row = [ordered]@{ Status = 'UNKNOWN'; Mailbox = $mailbox.UserPrincipalName; Type = $mailbox.RecipientTypeDetails; Part = $target.Part
            UsedGB = $null; QuotaGB = $null; PercentUsed = $null; HasArchive = ("$($mailbox.ArchiveStatus)" -eq 'Active'); Hint = '' }
        try {
            $stats = if ($target.Archive) { Get-EXOMailboxStatistics -UserPrincipalName $mailbox.UserPrincipalName -Archive -Properties TotalItemSize }
                else { Get-EXOMailboxStatistics -UserPrincipalName $mailbox.UserPrincipalName -Properties TotalItemSize }
            # TotalItemSize is text or a size object; both print as "x GB (n bytes)".
            $used = ConvertTo-Byte $stats.TotalItemSize
            if ($null -eq $used) { throw 'size not readable' }
            $row.UsedGB = [math]::Round($used / 1GB, 2)
            if ($target.Quota) {
                $row.QuotaGB = [math]::Round($target.Quota / 1GB, 2)
                $row.PercentUsed = [math]::Round(100 * $used / $target.Quota, 1)
                $row.Status = Get-Verdict $row.PercentUsed $WarnPercent $CriticalPercent
            } else {
                $row.Status = 'OK'
            }
            if ($row.Status -ne 'OK') {
                $row.Hint = if ($target.Archive) { 'Turn on auto-expanding archiving, or move old items out.' }
                    elseif ($row.HasArchive) { 'Check the retention policy moves old mail to the archive; empty Deleted Items and Recoverable Items if allowed.' }
                    else { 'Enable the online archive (with a retention policy), or assign a licence with a bigger mailbox.' }
            }
        } catch {
            $row.Hint = "Could not read size: $($_.Exception.Message)"
        }
        if ($row.Status -eq 'OK' -and -not $IncludeAll) { continue }
        [pscustomobject]$row
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'UNKNOWN', 'OK').IndexOf($_.Status) } }, @{ Expression = 'PercentUsed'; Descending = $true })

Write-Host ("{0} CRITICAL, {1} WARN, {2} UNKNOWN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object Status -eq 'UNKNOWN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains mailbox names)" }
if ($HtmlReport) {
    $head = '<title>Mailbox quota pressure</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Mailbox quota pressure</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
