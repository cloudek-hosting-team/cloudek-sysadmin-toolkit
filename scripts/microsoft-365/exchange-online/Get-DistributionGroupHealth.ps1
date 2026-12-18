<#
.SYNOPSIS
    Reviews distribution groups: nesting depth and loops, empty and ownerless groups, external
    members, and groups anyone on the internet can email.

.DESCRIPTION
    Read-only. Reads every distribution group (including mail-enabled security groups) and its
    members, expands nested groups, and returns one row per group with direct and total member
    counts, the nesting depth and its findings.

    Verdicts:
      CRITICAL  circular nesting (group A contains B, B contains A), which breaks expansion
      WARN      no owner; no members; nested more than -MaxDepth levels; external contacts or
                guests as members; accepts mail from outside senders and has -LargeGroup or more
                members (an easy target for spam and phishing)
      OK        none of the above (returned only with -IncludeAll)

.PARAMETER MaxDepth
    Nesting levels before WARN. Default 3.

.PARAMETER LargeGroup
    Total members at which accepting external mail becomes a finding. Default 50.

.PARAMETER IncludeAll
    Also return groups with no finding.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-DistributionGroupHealth.ps1

.EXAMPLE
    .\Get-DistributionGroupHealth.ps1 -IncludeAll -CsvPath .\groups.csv

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-DistributionGroup, Get-DistributionGroupMember).
    Role: View-Only Recipients or Global Reader.
    Properties used: Get-DistributionGroup Identity, DisplayName, PrimarySmtpAddress, ManagedBy,
    RequireSenderAuthenticationEnabled, RecipientTypeDetails; Get-DistributionGroupMember
    PrimarySmtpAddress, RecipientTypeDetails, DisplayName. Microsoft 365 groups are not included
    (they have owners in Entra ID; see Get-TeamsOwnershipReport.ps1 for teams).
    Speed: one member call per group.
    Status: parsed, linted and tested with stubbed Exchange cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 20)]
    [int]$MaxDepth = 3,

    [ValidateRange(1, 1000000)]
    [int]$LargeGroup = 50,

    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$groups = @(Get-DistributionGroup -ResultSize Unlimited)
if (-not $groups.Count) { Write-Warning 'No distribution groups were returned, so nothing was checked.' } else { Write-Host "Checking $($groups.Count) distribution group(s)." }

$members = @{}
foreach ($group in $groups) {
    $key = "$($group.PrimarySmtpAddress)".ToLowerInvariant()
    $members[$key] = @(Get-DistributionGroupMember -Identity "$($group.PrimarySmtpAddress)" -ResultSize Unlimited)
}

# Walk nested groups. Returns depth, the set of non-group members, and whether a loop was found.
function Get-Expansion([string]$Key, [string[]]$Path) {
    $result = [pscustomobject]@{ Depth = 0; People = [System.Collections.Generic.HashSet[string]]::new(); Loop = $false }
    foreach ($member in @($members[$Key])) {
        $address = "$($member.PrimarySmtpAddress)".ToLowerInvariant()
        if ("$($member.RecipientTypeDetails)" -match 'Group' -and $members.ContainsKey($address)) {
            if ($address -in $Path) { $result.Loop = $true; continue }
            $child = Get-Expansion $address ($Path + $address)
            $result.Depth = [math]::Max($result.Depth, $child.Depth + 1)
            if ($child.Loop) { $result.Loop = $true }
            foreach ($person in $child.People) { [void]$result.People.Add($person) }
        } else {
            [void]$result.People.Add($(if ($address) { $address } else { "$($member.DisplayName)" }))
        }
    }
    $result
}

$rows = foreach ($group in $groups) {
    $key = "$($group.PrimarySmtpAddress)".ToLowerInvariant()
    $direct = @($members[$key])
    $expansion = Get-Expansion $key @($key)
    $external = @($direct | Where-Object { "$($_.RecipientTypeDetails)" -in 'MailContact', 'MailUser', 'GuestMailUser' })
    $owners = @($group.ManagedBy | Where-Object { $_ -and "$_" -notmatch 'Organization Management' })
    $openToInternet = -not $group.RequireSenderAuthenticationEnabled

    $findings = [System.Collections.Generic.List[string]]::new(); $hints = [System.Collections.Generic.List[string]]::new()
    if ($expansion.Loop) { $findings.Add('circular nesting'); $hints.Add('Remove the nested group that points back to a parent.') }
    if (-not $owners.Count) { $findings.Add('no owner'); $hints.Add('Set ManagedBy to a person who can approve membership changes.') }
    if (-not $direct.Count) { $findings.Add('no members'); $hints.Add('Delete the group if nothing sends to it (check message trace first).') }
    if ($expansion.Depth -gt $MaxDepth) { $findings.Add("nested $($expansion.Depth) levels"); $hints.Add('Flatten the nesting so membership is easy to review.') }
    if ($external.Count) { $findings.Add("$($external.Count) external member(s)"); $hints.Add('Confirm external contacts and guests should receive this group''s mail.') }
    if ($openToInternet -and $expansion.People.Count -ge $LargeGroup) { $findings.Add('large group open to external senders'); $hints.Add('Require sender authentication unless outside senders must reach this group.') }
    $status = if ($expansion.Loop) { 'CRITICAL' } elseif ($findings.Count) { 'WARN' } else { 'OK' }

    if ($status -eq 'OK' -and -not $IncludeAll) { continue }
    [pscustomobject]@{
        Status         = $status
        Group          = $group.DisplayName
        Address        = "$($group.PrimarySmtpAddress)"
        Type           = "$($group.RecipientTypeDetails)"
        DirectMembers  = $direct.Count
        TotalMembers   = $expansion.People.Count
        NestingDepth   = $expansion.Depth
        Owners         = (@($owners | ForEach-Object { "$_" }) -join '; ')
        ExternalSender = $openToInternet
        Findings       = $findings -join '; '
        Hint           = $hints -join ' '
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Group)

Write-Host ("{0} CRITICAL, {1} WARN." -f @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Distribution group health</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Distribution group health</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
