<#
.SYNOPSIS
    Collects failed logons from the domain controllers and translates the status codes into plain
    reasons (wrong password, disabled, expired, clock skew, workstation restriction, ...).

.DESCRIPTION
    Read-only. Reads from each DC's Security log for the last -Hours hours:
      4625  An account failed to log on (Status / SubStatus NTSTATUS codes)
      4771  Kerberos pre-authentication failed (Kerberos failure codes)
      4776  The computer attempted to validate the credentials (NTLM; NTSTATUS codes)
    and groups them by user, source and reason, most frequent first.
    Many failures for one user from one source: a stale saved password. Failures for many users
    from one source: possible password spraying. Clock skew: see health/Get-AdTimeSyncHierarchy.ps1.

.PARAMETER Identity
    Only this sAMAccountName.

.PARAMETER Hours
    How far back to read. Default 4.

.PARAMETER ComputerName
    Domain controllers to read. Default: every DC in the domain.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdLogonFailureEvents.ps1 -Hours 1 | Select-Object -First 20

.NOTES
    Minimum rights: Event Log Readers on the DCs (or local admin). Failure auditing for logon,
    Kerberos authentication and credential validation must be enabled on DCs.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^[^"*()\\]{1,256}$')]
    [string]$Identity,
    [ValidateRange(1, 168)]
    [int]$Hours = 4,
    [string[]]$ComputerName,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$ntStatus = @{
    '0xc0000064' = 'user name does not exist'
    '0xc000006a' = 'wrong password'
    '0xc000006d' = 'bad user name or authentication information'
    '0xc000006f' = 'outside allowed logon hours'
    '0xc0000070' = 'not allowed from this workstation'
    '0xc0000071' = 'password expired'
    '0xc0000072' = 'account disabled'
    '0xc0000133' = 'clock difference with the DC is too large'
    '0xc000015b' = 'logon type not granted on this computer'
    '0xc000018c' = 'trust relationship failure'
    '0xc0000192' = 'Netlogon service not started'
    '0xc0000193' = 'account expired'
    '0xc0000224' = 'must change password at next logon'
    '0xc0000234' = 'account locked out'
    '0xc0000413' = 'blocked by an authentication firewall (selective authentication)'
}
$kerberos = @{
    '0x6'  = 'user name does not exist'
    '0x12' = 'account disabled, expired or locked out'
    '0x17' = 'password expired'
    '0x18' = 'wrong password'
    '0x25' = 'clock difference with the DC is too large'
    '0xe'  = 'encryption type not supported'
    '0x10' = 'smart card / PKINIT problem'
}
$start = (Get-Date).AddHours(-$Hours)
$rows = [System.Collections.Generic.List[object]]::new()
$results = [System.Collections.Generic.List[object]]::new()

foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try { $records = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'Security'; Id = 4625, 4771, 4776; StartTime = $start } -MaxEvents 5000) }
    catch {
        $results.Add((Write-AdFinding -Area 'Troubleshooting' -Check 'Logon failures' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message))
        continue
    }
    foreach ($record in $records) {
        $data = Get-AdEventData -EventRecord $record
        $user = "$($data['TargetUserName'])"
        if ($Identity -and $user -ne $Identity) { continue }
        $skip = $false
        $reason = ''
        $source = ''
        switch ($record.Id) {
            4625 {
                $code = "$($data['SubStatus'])".ToLowerInvariant()
                if (-not $ntStatus.ContainsKey($code)) { $code = "$($data['Status'])".ToLowerInvariant() }
                $reason = if ($ntStatus.ContainsKey($code)) { $ntStatus[$code] } else { "status $code" }
                $source = "$($data['WorkstationName']) $($data['IpAddress'])".Trim()
            }
            4771 {
                if ("$($data['Status'])" -eq '0x0') { $skip = $true }
                $code = "$($data['Status'])".ToLowerInvariant()
                $reason = if ($kerberos.ContainsKey($code)) { $kerberos[$code] } else { "Kerberos code $code" }
                $source = "$($data['IpAddress'])" -replace '^::ffff:', ''
            }
            4776 {
                $code = "$($data['Status'])".ToLowerInvariant()
                if ($code -eq '0x0') { $skip = $true }
                $reason = if ($ntStatus.ContainsKey($code)) { $ntStatus[$code] } else { "status $code" }
                $source = "$($data['Workstation'])"
            }
        }
        if ($skip) { continue }
        $rows.Add([pscustomobject]@{ User = $user; Source = $source; Reason = $reason; Event = $record.Id; Time = $record.TimeCreated; Dc = $dc })
    }
}

foreach ($group in ($rows | Group-Object User, Source, Reason | Sort-Object Count -Descending)) {
    $first = $group.Group[0]
    $results.Add([pscustomobject]@{
            User     = $first.User
            Source   = $first.Source
            Reason   = $first.Reason
            Count    = $group.Count
            Events   = (@($group.Group | ForEach-Object { $_.Event }) | Sort-Object -Unique) -join '/'
            LastSeen = (@($group.Group | Sort-Object Time)[-1]).Time
            Status   = $(if ($group.Count -ge 20) { 'CRITICAL' } elseif ($group.Count -ge 5) { 'WARN' } else { 'INFO' })
            Fix      = switch -Wildcard ($first.Reason) { 'wrong password' { 'Update the saved password on the source device or service.' } '*clock*' { 'Fix time sync on the source and the DCs.' } '*does not exist*' { 'Something uses a deleted or misspelt account; many different names from one source can be password spraying.' } default { 'Check the account settings with Get-AdUserDiagnostics.ps1.' } }
        })
}
if ($rows.Count -eq 0) { $results.Add((Write-AdFinding -Area 'Troubleshooting' -Check 'Logon failures' -Target $(if ($Identity) { $Identity } else { '(all users)' }) -Status 'OK' -Detail "No failures found in $Hours h (check failure auditing is on).")) }

Export-AdReport -InputObject $results -Title 'Logon failures' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
