<#
.SYNOPSIS
    Lists calendar delegates and explicit calendar permissions, and flags calendars that show more
    than free/busy to the whole organisation or publish details anonymously.

.DESCRIPTION
    Read-only. For each mailbox the script finds the calendar folder (its name depends on the
    mailbox language, for example "Calendar" or "Kalender") and reads its permissions:

      delegates           people who receive meeting requests on the owner's behalf, and whether
                          they can see private items
      explicit grants     Reviewer, Editor, Owner and similar rights given to named people
      Default/Anonymous   what everyone in the organisation, and anyone with a published link, sees

    Verdicts:
      CRITICAL  Anonymous has more than None (calendar details published to the internet)
      WARN      Default (everyone in the organisation) can see more than free/busy with subject
                and location (LimitedDetails); a delegate can see private items
      OK        a normal delegate or explicit grant

    Default and Anonymous rows at None, AvailabilityOnly or LimitedDetails are not returned.

.PARAMETER Mailbox
    Check only these mailboxes. Default: all user and room mailboxes.

.PARAMETER MaxMailboxes
    Check only the first N mailboxes. Default 0 (all).

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-CalendarPermissionReport.ps1 -Mailbox ceo@contoso.example

.EXAMPLE
    .\Get-CalendarPermissionReport.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-EXOMailbox, Get-EXOMailboxFolderStatistics,
    Get-EXOMailboxFolderPermission). Role: View-Only Recipients or Global Reader.
    Parameters checked against the installed module (Get-EXOMailboxFolderStatistics -Folderscope,
    Get-EXOMailboxFolderPermission -Identity). Not verified on Microsoft Learn: the output
    properties User, AccessRights and SharingPermissionFlags (Delegate, CanViewPrivateItems); they
    are what Exchange Online returns for calendar folders, and a missing flag is shown as blank.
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

$targets = if ($Mailbox) { $Mailbox } else { @(Get-EXOMailbox -ResultSize Unlimited -RecipientTypeDetails UserMailbox, RoomMailbox | ForEach-Object UserPrincipalName) }
$targets = @($targets)
if ($MaxMailboxes -gt 0) { $targets = @($targets | Select-Object -First $MaxMailboxes) }
if ($targets.Count) { Write-Host "Checking calendars in $($targets.Count) mailbox(es)." } else { Write-Warning 'No mailboxes were returned, so nothing was checked.' }

$quiet = 'None', 'AvailabilityOnly', 'LimitedDetails'
$rows = foreach ($id in $targets) {
    try {
        $folder = @(Get-EXOMailboxFolderStatistics -UserPrincipalName $id -Folderscope Calendar | Where-Object { "$($_.FolderType)" -eq 'Calendar' }) | Select-Object -First 1
        $name = if ($folder) { $folder.Name } else { 'Calendar' }
        $permissions = @(Get-EXOMailboxFolderPermission -Identity "${id}:\$name")
    } catch {
        [pscustomobject]@{ Status = 'UNKNOWN'; Mailbox = $id; User = ''; AccessRights = ''; Flags = ''; Hint = "Could not read calendar: $($_.Exception.Message)" }
        continue
    }
    foreach ($permission in $permissions) {
        $user = "$($permission.User)"
        $rights = @($permission.AccessRights | ForEach-Object { "$_" })
        $flags = if ($permission.PSObject.Properties['SharingPermissionFlags']) { "$($permission.SharingPermissionFlags)" } else { '' }
        $status = 'OK'; $hint = ''
        if ($user -eq 'Anonymous') {
            if (-not @($rights | Where-Object { $_ -ne 'None' }).Count) { continue }
            $status = 'CRITICAL'; $hint = 'The calendar is published to anyone with the link: stop publishing unless this is intended.'
        } elseif ($user -eq 'Default') {
            if (-not @($rights | Where-Object { $_ -notin $quiet }).Count) { continue }
            $status = 'WARN'; $hint = 'Everyone in the organisation can read full details: set Default back to AvailabilityOnly or LimitedDetails.'
        } elseif ($flags -match 'CanViewPrivateItems') {
            $status = 'WARN'; $hint = 'This delegate can read private appointments: confirm the owner wants that.'
        }
        [pscustomobject]@{ Status = $status; Mailbox = $id; User = $user; AccessRights = $rights -join ', '; Flags = $flags; Hint = $hint }
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'UNKNOWN', 'OK').IndexOf($_.Status) } }, Mailbox, User)

Write-Host ("{0} calendar permission(s): {1} CRITICAL, {2} WARN, {3} delegate(s)." -f $rows.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count,
    @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object { $_.Flags -match 'Delegate' }).Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains mailbox names)" }
if ($HtmlReport) {
    $head = '<title>Calendar permissions</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Calendar permissions and delegates</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
