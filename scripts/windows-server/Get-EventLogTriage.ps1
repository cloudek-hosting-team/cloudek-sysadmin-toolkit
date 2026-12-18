<#
.SYNOPSIS
    Groups recent errors and warnings in the System and Application logs and explains the common ones in plain English.

.DESCRIPTION
    Read-only. Reads Critical, Error and (optionally) Warning events from the last hours you choose,
    groups them by provider and event ID, and returns the noisiest groups first with a count, the
    first and last time seen, one sample message and, for well-known event IDs, what it usually
    means and where to look next.

    Verdicts: CRITICAL for groups that contain Critical-level events or known high-impact IDs
    (for example unexpected shutdown or disk errors), WARN for other errors, OK for warnings only.
    The meanings are a starting point, not a diagnosis: always read the full message.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER Hours
    How far back to look. Default 24.

.PARAMETER LogName
    Logs to read. Default System and Application.

.PARAMETER IncludeWarnings
    Also include Warning-level events (noisier).

.PARAMETER Top
    Number of groups to return per server. Default 25.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-EventLogTriage.ps1 -Hours 72 | Format-Table Count, Provider, EventId, Status, Meaning -Wrap

.EXAMPLE
    .\Get-EventLogTriage.ps1 -ComputerName APP01, APP02 -IncludeWarnings -HtmlReport .\events.html

.NOTES
    Rights: members of Event Log Readers can read System and Application; local administrator is simplest.
    The meanings for event IDs are based on Microsoft documentation and common field experience. They were
    not re-verified one by one against Microsoft Learn for this release (marked unverified); a given ID can
    mean different things from different providers, so the provider is matched too.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 8760)]
    [int]$Hours = 24,
    [ValidateNotNullOrEmpty()]
    [string[]]$LogName = @('System', 'Application'),
    [switch]$IncludeWarnings,
    [ValidateRange(1, 500)]
    [int]$Top = 25,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Provider|Id -> meaning, next step, high impact. Provider names are matched as a prefix-insensitive "contains".
$knownEvents = @(
    @{ P = 'Kernel-Power'; Id = 41; High = $true; M = 'The server restarted without shutting down cleanly (power loss, hard reset, crash or hang).'; F = 'Look for a bugcheck (event 1001) and dump files; run Get-UnexpectedShutdownReport.ps1.' }
    @{ P = 'EventLog'; Id = 6008; High = $true; M = 'The previous shutdown was unexpected.'; F = 'Pair it with Kernel-Power 41 and BugCheck 1001 around the same time.' }
    @{ P = 'BugCheck'; Id = 1001; High = $true; M = 'The server stopped with a blue screen (bugcheck) and wrote a dump.'; F = 'Analyse C:\Windows\MEMORY.DMP or Minidump with WinDbg; update the driver named in it.' }
    @{ P = 'disk'; Id = 7; High = $true; M = 'Bad block on a disk.'; F = 'Check the disk or SAN health now and make sure backups are good.' }
    @{ P = 'disk'; Id = 153; High = $true; M = 'Disk I/O was retried (storage path slow or flapping).'; F = 'Check storage, HBA/NIC drivers, multipath and SAN logs.' }
    @{ P = 'storport'; Id = 129; High = $true; M = 'Storage adapter reset because I/O timed out.'; F = 'Update storage driver and firmware; check the SAN or hypervisor storage latency.' }
    @{ P = 'Ntfs'; Id = 55; High = $true; M = 'File system corruption was detected.'; F = 'Schedule chkdsk /scan on the volume and verify backups.' }
    @{ P = 'Ntfs'; Id = 98; High = $false; M = 'Volume health check result.'; F = 'Read the message: if it says the volume needs repair, run chkdsk /scan.' }
    @{ P = 'Service Control Manager'; Id = 7000; High = $false; M = 'A service failed to start.'; F = 'Check the service account password and the binary path; try starting it by hand.' }
    @{ P = 'Service Control Manager'; Id = 7009; High = $false; M = 'A service did not start in time (timeout).'; F = 'Often slow disk or a dependency; check what the service waits for.' }
    @{ P = 'Service Control Manager'; Id = 7023; High = $false; M = 'A service stopped with an error.'; F = 'Read the error code in the message and the application log of that product.' }
    @{ P = 'Service Control Manager'; Id = 7031; High = $false; M = 'A service crashed and Windows restarted it (recovery action).'; F = 'Look for Application Error 1000 for the same process at the same time.' }
    @{ P = 'Service Control Manager'; Id = 7034; High = $false; M = 'A service crashed unexpectedly.'; F = 'Look for Application Error 1000 and the product logs.' }
    @{ P = 'Service Control Manager'; Id = 7038; High = $false; M = 'A service could not log on with its configured account (usually a changed password).'; F = 'Update the service password or move it to a gMSA.' }
    @{ P = 'Application Error'; Id = 1000; High = $false; M = 'An application crashed. The message names the program and the faulting module.'; F = 'Update or repair the named application; check the faulting module.' }
    @{ P = 'Application Hang'; Id = 1002; High = $false; M = 'An application stopped responding and was closed.'; F = 'Check resource pressure at that time and the vendor logs.' }
    @{ P = '.NET Runtime'; Id = 1026; High = $false; M = 'A .NET application stopped with an unhandled exception.'; F = 'The message has the exception and stack; pass it to the application owner.' }
    @{ P = 'DistributedCOM'; Id = 10016; High = $false; M = 'DCOM permission warning. Usually harmless noise on its own.'; F = 'Ignore unless an application is actually failing.' }
    @{ P = 'NETLOGON'; Id = 5719; High = $false; M = 'No domain controller could be reached to set up a secure session.'; F = 'Check DNS client settings, network at boot and DC availability (run Test-DnsResolution.ps1).' }
    @{ P = 'DNS Client Events'; Id = 1014; High = $false; M = 'A DNS name could not be resolved in time.'; F = 'Check the DNS servers configured on the NIC (run Test-DnsResolution.ps1).' }
    @{ P = 'Time-Service'; Id = 36; High = $false; M = 'The clock has not synchronised for a long time.'; F = 'Run Test-TimeSync.ps1 and check UDP 123 to the time source.' }
    @{ P = 'Time-Service'; Id = 129; High = $false; M = 'The time service could not reach a domain time source.'; F = 'Check DC reachability and UDP 123.' }
    @{ P = 'Schannel'; Id = 36874; High = $false; M = 'A TLS client offered no protocol or cipher the server accepts.'; F = 'Old client or hardened server; run Get-TlsProtocolConfiguration.ps1 and find the client.' }
    @{ P = 'Schannel'; Id = 36887; High = $false; M = 'A fatal TLS alert was received from the other side.'; F = 'Often harmless; investigate only if a service is failing.' }
    @{ P = 'Schannel'; Id = 36888; High = $false; M = 'A fatal TLS alert was generated by this server.'; F = 'Check certificates and protocol settings if clients report errors.' }
    @{ P = 'WindowsUpdateClient'; Id = 20; High = $false; M = 'A Windows update failed to install.'; F = 'Run Get-PatchCompliance.ps1 and check C:\Windows\Logs\CBS\CBS.log.' }
    @{ P = 'User32'; Id = 1074; High = $false; M = 'Someone or something asked for a restart or shutdown; the message names the process and reason.'; F = 'Expected after patching; otherwise find who started it.' }
    @{ P = 'Microsoft-Windows-WAS'; Id = 5002; High = $true; M = 'IIS disabled an application pool after repeated worker process failures (rapid-fail protection).'; F = 'Run Get-IisAppPoolHealth.ps1 and fix the crash before starting the pool.' }
    @{ P = 'Microsoft-Windows-WAS'; Id = 5011; High = $false; M = 'An IIS worker process had a fatal communication error with WAS (often a crash).'; F = 'Look for Application Error 1000 for w3wp.exe at the same time.' }
    @{ P = 'Microsoft-Windows-WAS'; Id = 5010; High = $false; M = 'An IIS worker process did not answer the health ping in time (hung or very busy).'; F = 'Capture a dump of the hung w3wp.exe; check the application.' }
)

function Get-EventMeaning {
    param([string]$Provider, [int]$Id)
    foreach ($known in $knownEvents) {
        if ($known.Id -eq $Id -and $Provider -like "*$($known.P)*") { return $known }
    }
    $null
}

$probe = {
    param([string[]]$Logs, [int]$Hours, [bool]$Warnings)
    $levels = @(1, 2)
    if ($Warnings) { $levels += 3 }
    $since = (Get-Date).AddHours(-$Hours)
    foreach ($log in $Logs) {
        try {
            Get-WinEvent -FilterHashtable @{ LogName = $log; Level = $levels; StartTime = $since } -ErrorAction Stop |
                Select-Object LogName, ProviderName, Id, Level, TimeCreated, @{ n = 'Message'; e = { if ($_.Message) { ($_.Message -split "`r?`n")[0] } else { '' } } }
        } catch {
            # Get-WinEvent throws when nothing matches; that is not a failure.
            if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
        }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $arguments = @($LogName, $Hours, [bool]$IncludeWarnings)
        $events = @(if ($isLocal) { & $probe @arguments } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $arguments -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Log = ''; Provider = ''; EventId = $null; Count = $null; FirstSeen = $null; LastSeen = $null
            Status = 'UNKNOWN'; Meaning = "Could not read the event log: $($_.Exception.Message)"; Fix = 'Check WinRM and Event Log Readers membership.'; Sample = '' }
        continue
    }
    if ($events.Count -eq 0) {
        [pscustomobject]@{ Computer = $computer; Log = ($LogName -join ','); Provider = ''; EventId = $null; Count = 0; FirstSeen = $null; LastSeen = $null
            Status = 'OK'; Meaning = "No matching events in the last $Hours hours."; Fix = ''; Sample = '' }
        continue
    }
    $events | Group-Object -Property LogName, ProviderName, Id | Sort-Object Count -Descending | Select-Object -First $Top | ForEach-Object {
        $first = $_.Group[0]
        $known = Get-EventMeaning -Provider $first.ProviderName -Id $first.Id
        $hasCritical = @($_.Group | Where-Object { $_.Level -eq 1 }).Count -gt 0
        $hasError = @($_.Group | Where-Object { $_.Level -eq 2 }).Count -gt 0
        $status = if ($hasCritical -or ($known -and $known.High)) { 'CRITICAL' } elseif ($hasError) { 'WARN' } else { 'OK' }
        $times = $_.Group | ForEach-Object { [datetime]$_.TimeCreated } | Sort-Object
        [pscustomobject]@{
            Computer  = $computer
            Log       = $first.LogName
            Provider  = $first.ProviderName
            EventId   = $first.Id
            Count     = $_.Count
            FirstSeen = $times[0]
            LastSeen  = $times[-1]
            Status    = $status
            Meaning   = if ($known) { $known.M } else { 'Not in the built-in list. Search the provider and ID on Microsoft Learn.' }
            Fix       = if ($known) { $known.F } else { '' }
            Sample    = $first.Message
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Event log triage' -PreContent "<h1>Event log triage (last $Hours hours)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
