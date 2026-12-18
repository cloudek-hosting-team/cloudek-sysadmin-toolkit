<#
.SYNOPSIS
    Finds which computer keeps locking out an account, from the domain controllers' Security logs.

.DESCRIPTION
    Read-only. Collects, for the last -Hours hours:
      - event 4740 (account locked out) from the PDC emulator, or every DC with -AllDomainControllers;
        the "Caller Computer Name" is the machine that sent the bad passwords;
      - event 4771 (Kerberos pre-authentication failed) with failure code 0x18 (bad password),
        which gives the client IP address;
      - event 4776 (NTLM credential validation) with error 0xC000006A (bad password), which gives
        the workstation name;
      - the current lockout state and badPwdCount on each DC.
    Results are grouped by source so the top row is usually the culprit: a phone with an old
    password, a mapped drive, a scheduled task, a service or a disconnected RDP session.

.PARAMETER Identity
    sAMAccountName to investigate. Leave empty to list every lockout in the window.

.PARAMETER Hours
    How far back to search. Default 24.

.PARAMETER AllDomainControllers
    Read 4740 from every DC, not only the PDC emulator (needed if the PDC is unreachable).

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Find-AdAccountLockoutSource.ps1 -Identity jsmith

.EXAMPLE
    .\Find-AdAccountLockoutSource.ps1 -Hours 4

.NOTES
    Minimum rights: Event Log Readers on the DCs (or local admin). Needs "Audit User Account
    Management", "Audit Kerberos Authentication Service" and "Audit Credential Validation" failure
    auditing on DCs (enabled in Microsoft's DC baselines).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[^"*()\\]{1,256}$')]
    [string]$Identity,
    [ValidateRange(1, 720)]
    [int]$Hours = 24,
    [switch]$AllDomainControllers,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$domain = Get-ADDomain @splat
$dcs = @(Get-AdDomainControllerName -Server $Server)
$lockoutDcs = if ($AllDomainControllers) { $dcs } else { @($domain.PDCEmulator) }
$start = (Get-Date).AddHours(-$Hours)
$events = [System.Collections.Generic.List[object]]::new()
$results = [System.Collections.Generic.List[object]]::new()

function Add-Event([string]$Dc, [hashtable]$Filter, [scriptblock]$Map) {
    try {
        foreach ($record in @(Get-AdWinEvent -ComputerName $Dc -FilterHashtable $Filter -MaxEvents 2000)) {
            $data = Get-AdEventData -EventRecord $record
            if ($Identity -and "$($data['TargetUserName'])" -ne $Identity) { continue }
            $mapped = & $Map $data
            if ($mapped) { $events.Add([pscustomobject]@{ Time = $record.TimeCreated; Dc = $Dc; Event = $record.Id; User = "$($data['TargetUserName'])"; Source = $mapped }) }
        }
    }
    catch { $results.Add((Write-AdFinding -Area 'Troubleshooting' -Check "Event $($Filter.Id)" -Target $Dc -Status 'UNKNOWN' -Detail $_.Exception.Message)) }
}

foreach ($dc in $lockoutDcs) {
    Add-Event $dc @{ LogName = 'Security'; Id = 4740; StartTime = $start } { param($d) "computer $($d['TargetDomainName'])" }
}
if ($Identity) {
    foreach ($dc in $dcs) {
        Add-Event $dc @{ LogName = 'Security'; Id = 4771; StartTime = $start } { param($d) if ("$($d['Status'])" -eq '0x18') { "IP $("$($d['IpAddress'])" -replace '^::ffff:', '')" } }
        Add-Event $dc @{ LogName = 'Security'; Id = 4776; StartTime = $start } { param($d) if ("$($d['Status'])" -match '^0x[cC]000006[aA]$') { "workstation $($d['Workstation'])" } }
    }
}

foreach ($group in ($events | Group-Object User, Source | Sort-Object Count -Descending)) {
    $first = @($group.Group | Sort-Object Time)[0]
    $last = @($group.Group | Sort-Object Time)[-1]
    $results.Add([pscustomobject]@{
            Area   = 'Troubleshooting'
            Check  = 'Lockout / bad password source'
            Target = $first.User
            Status = $(if (@($group.Group | Where-Object { $_.Event -eq 4740 }).Count) { 'CRITICAL' } else { 'WARN' })
            Detail = ("{0}: {1} event(s) ({2}) from {3:yyyy-MM-dd HH:mm} to {4:yyyy-MM-dd HH:mm}" -f $first.Source, $group.Count, ((@($group.Group | ForEach-Object { $_.Event }) | Sort-Object -Unique) -join '/'), $first.Time, $last.Time)
            Fix    = 'On that source check saved credentials (Credential Manager), mapped drives, services, scheduled tasks, mobile mail apps and old RDP sessions.'
        })
}

if ($Identity) {
    foreach ($dc in $dcs) {
        try {
            $user = Get-ADUser -Identity $Identity -Server $dc -Properties LockedOut, badPwdCount, badPasswordTime, lockoutTime
            $badTime = ConvertFrom-AdFileTime (Get-AdValue $user 'badPasswordTime')
            $results.Add((Write-AdFinding -Area 'Troubleshooting' -Check 'Lockout state' -Target "$Identity on $dc" -Status $(if (Get-AdValue $user 'LockedOut') { 'CRITICAL' } elseif ([int](Get-AdValue $user 'badPwdCount') -gt 0) { 'WARN' } else { 'OK' }) -Detail ("LockedOut={0}; badPwdCount={1}; last bad password {2}" -f (Get-AdValue $user 'LockedOut'), (Get-AdValue $user 'badPwdCount'), $badTime)))
        }
        catch { $results.Add((Write-AdFinding -Area 'Troubleshooting' -Check 'Lockout state' -Target "$Identity on $dc" -Status 'UNKNOWN' -Detail $_.Exception.Message)) }
    }
}
if ($events.Count -eq 0) { $results.Insert(0, (Write-AdFinding -Area 'Troubleshooting' -Check 'Lockout / bad password source' -Target $(if ($Identity) { $Identity } else { '(all users)' }) -Status 'OK' -Detail "No matching events in $Hours h (check that failure auditing is enabled).")) }

Export-AdReport -InputObject $results -Title 'Account lockout source' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
