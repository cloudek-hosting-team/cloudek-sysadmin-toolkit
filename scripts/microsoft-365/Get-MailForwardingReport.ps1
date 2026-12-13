<#
.SYNOPSIS
    Finds mailboxes and inbox rules that forward or redirect mail.

.DESCRIPTION
    Read-only. Unexpected forwarding is a common sign of a compromised mailbox. Reports mailbox
    forwarding settings and enabled inbox rules that forward or redirect. A mailbox that cannot be
    read is reported as UNKNOWN, not as clean.

.PARAMETER MaxMailboxes
    Limit the number of mailboxes checked. Default 0 (all).

.EXAMPLE
    .\Get-MailForwardingReport.ps1 -MaxMailboxes 50

.NOTES
    Needs the ExchangeOnlineManagement module and a role that can read mailboxes and inbox rules.
    Does not check transport rules. Checking inbox rules is slow in large tenants.
    Status: linted and tested with stubbed Exchange cmdlets; not yet run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 1000000)]
    [int]$MaxMailboxes = 0
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ExchangeOnlineManagement
Connect-ExchangeOnline -ShowBanner:$false

function Format-Row($Mailbox, [string]$Source, [string]$Target, [string]$Status) {
    [pscustomobject]@{ Mailbox = $Mailbox; Source = $Source; Target = $Target; Status = $Status }
}

$mailboxes = @(Get-EXOMailbox -ResultSize Unlimited -Properties ForwardingAddress, ForwardingSmtpAddress)
if ($MaxMailboxes -gt 0) { $mailboxes = @($mailboxes | Select-Object -First $MaxMailboxes) }
# Say how much was read, so an empty report cannot be mistaken for a clean one.
if ($mailboxes.Count) { Write-Host "Checking $($mailboxes.Count) mailbox(es)." }
else { Write-Warning 'No mailboxes were returned, so nothing was checked. Check your role and the tenant you signed in to.' }

foreach ($mailbox in $mailboxes) {
    $id = $mailbox.UserPrincipalName
    if ($mailbox.ForwardingSmtpAddress) { Format-Row $id 'Mailbox setting (SMTP)' $mailbox.ForwardingSmtpAddress 'FORWARDING' }
    if ($mailbox.ForwardingAddress) { Format-Row $id 'Mailbox setting (recipient)' $mailbox.ForwardingAddress 'FORWARDING' }
    try {
        foreach ($rule in @(Get-InboxRule -Mailbox $id)) {
            if (-not $rule -or -not $rule.Enabled) { continue }
            $targets = @(@($rule.ForwardTo) + @($rule.ForwardAsAttachmentTo) + @($rule.RedirectTo) | Where-Object { $_ })
            if ($targets.Count) { Format-Row $id "Inbox rule: $($rule.Name)" ($targets -join ';') 'FORWARDING' }
        }
    } catch {
        Format-Row $id 'Inbox rules' $_.Exception.Message 'UNKNOWN'
    }
}
