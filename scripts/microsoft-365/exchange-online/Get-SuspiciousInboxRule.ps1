<#
.SYNOPSIS
    Scores inbox rules for the patterns attackers use after taking over a mailbox: hide replies,
    delete warnings, forward out, and rules with meaningless names.

.DESCRIPTION
    Read-only. In business email compromise the attacker usually adds an inbox rule so the real user
    never sees replies from the people being defrauded. Get-MailForwardingReport.ps1 finds rules
    that forward; this script looks at every enabled rule, including hidden ones, and adds points
    for each warning sign:

      +3  forwards or redirects to an address outside your accepted domains
      +1  forwards or redirects inside the organisation
      +2  deletes messages, or moves them to RSS Feeds, RSS Subscriptions, Conversation History,
          Archive, Junk or Deleted Items
      +1  marks messages as read
      +2  matches words such as invoice, payment, bank, wire, password, security, hacked, phish
      +1  stops processing further rules
      +1  name is one or two characters or only punctuation (for example "." or "..")

    Verdicts: CRITICAL at 4 points or more, WARN at 2-3. Rules under 2 points are not returned.
    A mailbox whose rules cannot be read is returned as UNKNOWN.

.PARAMETER Mailbox
    Check only these mailboxes (UPN or address). Default: all user and shared mailboxes.

.PARAMETER MaxMailboxes
    Check only the first N mailboxes. Default 0 (all).

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-SuspiciousInboxRule.ps1 -Mailbox user@contoso.example
    Checks one mailbox during an incident.

.EXAMPLE
    .\Get-SuspiciousInboxRule.ps1 -HtmlReport .\inbox-rules.html

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-EXOMailbox, Get-InboxRule, Get-AcceptedDomain).
    Role: View-Only Recipients plus a role that can read inbox rules (Global Reader works;
    View-Only Organization Management in Exchange works).
    Get-InboxRule -IncludeHidden and the rule properties (DeleteMessage, MoveToFolder, MarkAsRead,
    SubjectContainsWords, BodyContainsWords, SubjectOrBodyContainsWords, ForwardTo,
    ForwardAsAttachmentTo, RedirectTo, StopProcessingRules) are as documented for Get-InboxRule;
    not verified against a live tenant. The scoring is this script's own heuristic.
    Speed: one call per mailbox; large tenants should use -Mailbox or -MaxMailboxes.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
    Output contains mailbox names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [string[]]$Mailbox,

    [ValidateRange(0, 1000000)]
    [int]$MaxMailboxes = 0,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$domains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLowerInvariant() })
$keywords = 'invoice', 'payment', 'paid', 'bank', 'wire', 'transfer', 'remit', 'password', 'security', 'hack', 'phish', 'compromis', 'suspicious', 'verify', 'helpdesk', 'fraud'
$hiddenFolders = 'RSS Feeds|RSS Subscriptions|Conversation History|Archive|Junk|Deleted Items'

function Test-External([string]$Address) {
    # Recipients appear as '"Name" [SMTP:user@domain]' or as a plain address or display name.
    if ($Address -match '([A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+))') { return $Matches[2].ToLowerInvariant() -notin $domains }
    $false
}

$targets = if ($Mailbox) { $Mailbox } else {
    $all = @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox | ForEach-Object UserPrincipalName)
    if ($MaxMailboxes -gt 0) { $all | Select-Object -First $MaxMailboxes } else { $all }
}
$targets = @($targets)
if ($targets.Count) { Write-Host "Checking inbox rules in $($targets.Count) mailbox(es)." }
else { Write-Warning 'No mailboxes were returned, so nothing was checked. Check your role and the tenant you signed in to.' }

$rows = foreach ($id in $targets) {
    try { $rules = @(Get-InboxRule -Mailbox $id -IncludeHidden) }
    catch {
        [pscustomobject]@{ Status = 'UNKNOWN'; Mailbox = $id; Rule = ''; Score = $null; Signs = $_.Exception.Message; Hint = 'Check your role can read inbox rules.' }
        continue
    }
    foreach ($rule in $rules) {
        if (-not $rule -or -not $rule.Enabled -or $rule.Name -eq 'Junk E-mail Rule') { continue }
        $score = 0; $signs = [System.Collections.Generic.List[string]]::new()

        $recipients = @(@($rule.ForwardTo) + @($rule.ForwardAsAttachmentTo) + @($rule.RedirectTo) | Where-Object { $_ } | ForEach-Object { "$_" })
        $external = @($recipients | Where-Object { Test-External $_ })
        if ($external.Count) { $score += 3; $signs.Add("forwards outside: $($external -join ', ')") }
        elseif ($recipients.Count) { $score += 1; $signs.Add("forwards inside: $($recipients -join ', ')") }

        if ($rule.DeleteMessage) { $score += 2; $signs.Add('deletes messages') }
        elseif ($rule.MoveToFolder -and "$($rule.MoveToFolder)" -match $hiddenFolders) { $score += 2; $signs.Add("moves to $($rule.MoveToFolder)") }
        if ($rule.MarkAsRead) { $score += 1; $signs.Add('marks as read') }

        $words = @(@($rule.SubjectContainsWords) + @($rule.BodyContainsWords) + @($rule.SubjectOrBodyContainsWords) | Where-Object { $_ } | ForEach-Object { "$_" })
        $hits = @($words | Where-Object { $word = $_; @($keywords | Where-Object { $word -match $_ }).Count })
        if ($hits.Count) { $score += 2; $signs.Add("matches words: $($hits -join ', ')") }

        if ($rule.StopProcessingRules) { $score += 1; $signs.Add('stops other rules') }
        if ("$($rule.Name)".Trim().Length -le 2 -or "$($rule.Name)" -match '^[\W_]+$') { $score += 1; $signs.Add("meaningless name '$($rule.Name)'") }

        if ($score -lt 2) { continue }
        [pscustomobject]@{
            Status  = $(if ($score -ge 4) { 'CRITICAL' } else { 'WARN' })
            Mailbox = $id
            Rule    = $rule.Name
            Score   = $score
            Signs   = $signs -join '; '
            Hint    = $(if ($score -ge 4) { 'Ask the user whether they made this rule; if not, treat the mailbox as compromised: reset password, revoke sessions, remove the rule.' } else { 'Confirm with the user that the rule is theirs and still needed.' })
        }
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'UNKNOWN').IndexOf($_.Status) } }, @{ Expression = 'Score'; Descending = $true })

Write-Host ("{0} CRITICAL, {1} WARN, {2} UNKNOWN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object Status -eq 'UNKNOWN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains mailbox names)" }
if ($HtmlReport) {
    $head = '<title>Suspicious inbox rules</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Suspicious inbox rules</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
