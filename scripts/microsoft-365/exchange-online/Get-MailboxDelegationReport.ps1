<#
.SYNOPSIS
    Lists who has Full Access, Send As and Send on Behalf on each mailbox, and flags delegations that
    point at deleted accounts or open a personal mailbox to others.

.DESCRIPTION
    Read-only. Reads explicit (not inherited) mailbox permissions for user and shared mailboxes and
    returns one row per mailbox, delegate and right.

    Verdicts:
      CRITICAL  a right granted to Everyone, Anonymous or Authenticated Users
      WARN      a right held by an account that no longer resolves (shown as a SID, usually a
                deleted user); Full Access or Send As on a personal (user) mailbox
      OK        delegation on a shared mailbox to a named person or group

.PARAMETER Mailbox
    Check only these mailboxes. Default: all user and shared mailboxes.

.PARAMETER MaxMailboxes
    Check only the first N mailboxes. Default 0 (all).

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-MailboxDelegationReport.ps1 | Where-Object Status -ne 'OK'

.EXAMPLE
    .\Get-MailboxDelegationReport.ps1 -Mailbox finance@contoso.example -CsvPath .\finance-delegates.csv

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-EXOMailbox, Get-EXOMailboxPermission,
    Get-EXORecipientPermission). Role: View-Only Recipients or Global Reader.
    Parameters checked against the installed module: Get-EXOMailboxPermission -UserPrincipalName,
    Get-EXORecipientPermission -UserPrincipalName -AccessRights. Output properties used: User,
    AccessRights, IsInherited, Deny (mailbox permission) and Trustee, AccessRights (recipient
    permission), GrantSendOnBehalfTo (mailbox).
    Speed: two calls per mailbox.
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

$mailboxes = if ($Mailbox) { @($Mailbox | ForEach-Object { Get-EXOMailbox -Identity $_ -Properties GrantSendOnBehalfTo }) }
    else { @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, SharedMailbox -Properties GrantSendOnBehalfTo) }
if ($MaxMailboxes -gt 0) { $mailboxes = @($mailboxes | Select-Object -First $MaxMailboxes) }
if ($mailboxes.Count) { Write-Host "Checking $($mailboxes.Count) mailbox(es)." }
else { Write-Warning 'No mailboxes were returned, so nothing was checked.' }

function Get-Verdict([string]$Delegate, [string]$Type, [string]$Right) {
    if ($Delegate -match '^(Everyone|Anonymous|NT AUTHORITY\\Authenticated Users|Default)$') {
        return 'CRITICAL', 'Remove this right: it opens the mailbox to everyone.'
    }
    if ($Delegate -match '^S-1-5-21-') { return 'WARN', 'The delegate no longer exists (deleted account): remove the leftover permission.' }
    if ($Type -eq 'UserMailbox' -and $Right -in 'FullAccess', 'SendAs') { return 'WARN', 'Personal mailbox shared with someone else: confirm the owner agreed, or move the shared work to a shared mailbox.' }
    'OK', ''
}

$rows = foreach ($box in $mailboxes) {
    $id = $box.UserPrincipalName
    $type = "$($box.RecipientTypeDetails)"
    $grants = [System.Collections.Generic.List[object]]::new()
    try {
        foreach ($permission in @(Get-EXOMailboxPermission -UserPrincipalName $id)) {
            if ($permission.IsInherited -or $permission.Deny -or "$($permission.User)" -match '^NT AUTHORITY\\SELF$') { continue }
            if (@($permission.AccessRights) -match 'FullAccess') { $grants.Add(@("$($permission.User)", 'FullAccess')) }
        }
        foreach ($permission in @(Get-EXORecipientPermission -UserPrincipalName $id -AccessRights SendAs)) {
            if ("$($permission.Trustee)" -match '^NT AUTHORITY\\SELF$') { continue }
            $grants.Add(@("$($permission.Trustee)", 'SendAs'))
        }
    } catch {
        [pscustomobject]@{ Status = 'UNKNOWN'; Mailbox = $id; Type = $type; Delegate = ''; Right = ''; Hint = "Could not read permissions: $($_.Exception.Message)" }
        continue
    }
    foreach ($delegate in @($box.GrantSendOnBehalfTo | Where-Object { $_ })) { $grants.Add(@("$delegate", 'SendOnBehalf')) }

    foreach ($grant in $grants) {
        $verdict = Get-Verdict $grant[0] $type $grant[1]
        [pscustomobject]@{ Status = $verdict[0]; Mailbox = $id; Type = $type; Delegate = $grant[0]; Right = $grant[1]; Hint = $verdict[1] }
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'UNKNOWN', 'OK').IndexOf($_.Status) } }, Mailbox, Delegate)

Write-Host ("{0} delegation(s): {1} CRITICAL, {2} WARN, {3} UNKNOWN." -f $rows.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count,
    @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object Status -eq 'UNKNOWN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains mailbox names)" }
if ($HtmlReport) {
    $head = '<title>Mailbox delegation</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Mailbox delegation</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
