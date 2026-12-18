<#
.SYNOPSIS
    Checks shared mailboxes for the three common problems: sign-in left enabled, no one with access,
    and size over the 50 GB limit that applies without a licence.

.DESCRIPTION
    Read-only. A shared mailbox is a normal account with a password nobody manages. If sign-in is
    left enabled it can be password-sprayed, and a mailbox nobody can open is usually forgotten
    data. The script checks every shared mailbox:

      sign-in enabled       the account behind the mailbox can sign in (should be blocked)
      no Full Access        no person or group has Full Access, so nobody reads it
      size over 50 GB       a shared mailbox over 50 GB needs a licence (or an archive) to keep
                            receiving mail

    Verdicts:
      CRITICAL  sign-in is enabled
      WARN      no one has Full Access; size over 45 GB (close to or past 50 GB)
      OK        none of the above (returned only with -IncludeAll)

.PARAMETER IncludeAll
    Also return shared mailboxes with no finding.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-SharedMailboxHygiene.ps1

.EXAMPLE
    .\Get-SharedMailboxHygiene.ps1 -IncludeAll -CsvPath .\shared-mailboxes.csv

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-EXOMailbox, Get-EXOMailboxPermission,
    Get-EXOMailboxStatistics, Get-User). Role: View-Only Recipients or Global Reader.
    Not verified on Microsoft Learn: the AccountDisabled property of Get-User output is taken from
    Exchange Online's Get-User results; if it is missing the sign-in check shows UNKNOWN. You can
    confirm sign-in state in Entra ID (accountEnabled) as well.
    A shared mailbox with a licence (or an archive) may legitimately be over 50 GB: the size
    finding says check, not fix.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
    Output contains mailbox names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails SharedMailbox -Properties ArchiveStatus)
if (-not $mailboxes.Count) { Write-Warning 'No shared mailboxes were returned, so nothing was checked.' }
$accounts = @{}
foreach ($account in @(Get-User -ResultSize Unlimited -RecipientTypeDetails SharedMailbox)) { $accounts["$($account.UserPrincipalName)".ToLowerInvariant()] = $account }

$rows = foreach ($box in $mailboxes) {
    $id = $box.UserPrincipalName
    $findings = [System.Collections.Generic.List[string]]::new(); $hints = [System.Collections.Generic.List[string]]::new(); $status = 'OK'

    $account = $accounts["$id".ToLowerInvariant()]
    $signIn = 'UNKNOWN'
    if ($account -and $account.PSObject.Properties['AccountDisabled']) {
        $signIn = if ($account.AccountDisabled) { 'Blocked' } else { 'Enabled' }
    }
    if ($signIn -eq 'Enabled') { $status = 'CRITICAL'; $findings.Add('sign-in enabled'); $hints.Add('Block sign-in for the account in Entra ID; people use the mailbox through delegation.') }
    elseif ($signIn -eq 'UNKNOWN') { $findings.Add('sign-in state unknown') }

    $delegates = @(Get-EXOMailboxPermission -UserPrincipalName $id | Where-Object { -not $_.IsInherited -and -not $_.Deny -and "$($_.User)" -notmatch '^NT AUTHORITY\\' -and @($_.AccessRights) -match 'FullAccess' })
    if (-not $delegates.Count) {
        if ($status -eq 'OK') { $status = 'WARN' }
        $findings.Add('no one has Full Access'); $hints.Add('Find an owner and grant Full Access, or retire the mailbox.')
    }

    $usedGB = $null
    $stats = Get-EXOMailboxStatistics -UserPrincipalName $id -Properties TotalItemSize
    if ("$($stats.TotalItemSize)" -match '\(([\d,\.\s]+) bytes\)') { $usedGB = [math]::Round(([double]($Matches[1] -replace '[^\d]', '')) / 1GB, 1) }
    if ($null -ne $usedGB -and $usedGB -ge 45) {
        if ($status -eq 'OK') { $status = 'WARN' }
        $findings.Add("size $usedGB GB"); $hints.Add('Over 50 GB needs an Exchange Online Plan 2 (or similar) licence, or an archive with a retention policy.')
    }

    if ($status -eq 'OK' -and -not $IncludeAll) { continue }
    [pscustomobject]@{
        Status     = $status
        Mailbox    = $id
        SignIn     = $signIn
        Delegates  = (@($delegates | ForEach-Object { "$($_.User)" }) -join '; ')
        UsedGB     = $usedGB
        HasArchive = ("$($box.ArchiveStatus)" -eq 'Active')
        Findings   = $findings -join '; '
        Hint       = $hints -join ' '
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Mailbox)

Write-Host ("Checked {0} shared mailbox(es): {1} CRITICAL, {2} WARN." -f $mailboxes.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains mailbox names)" }
if ($HtmlReport) {
    $head = '<title>Shared mailbox hygiene</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Shared mailbox hygiene</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
