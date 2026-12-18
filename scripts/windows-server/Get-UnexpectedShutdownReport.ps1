<#
.SYNOPSIS
    Lists restarts, unexpected shutdowns, blue screens and slow boots so you can tell planned from unplanned downtime.

.DESCRIPTION
    Read-only. Builds a timeline from the System log for the last days you choose:
      Kernel-Power 41   restart without a clean shutdown           CRITICAL
      EventLog 6008     previous shutdown was unexpected            CRITICAL
      BugCheck 1001     blue screen, dump written                   CRITICAL
      User32 1074       planned restart/shutdown, names who asked   OK
      EventLog 6005/6006 event log service started/stopped (boot and clean shutdown markers)  OK
    It also reads boot duration from Microsoft-Windows-Diagnostics-Performance/Operational event 100
    when that log exists, and marks boots slower than -SlowBootSeconds as WARN.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER Days
    How far back to look. Default 30.

.PARAMETER SlowBootSeconds
    Boot duration that gives WARN. Default 300 (five minutes).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-UnexpectedShutdownReport.ps1 -Days 90 | Where-Object Status -ne 'OK'

.EXAMPLE
    .\Get-UnexpectedShutdownReport.ps1 -ComputerName SQL01 -HtmlReport .\sql01-restarts.html

.NOTES
    Rights: Event Log Readers or local administrator. The Diagnostics-Performance log usually needs
    administrator rights to read.
    Event IDs 41, 6005, 6006, 6008, 1074 and 1001 are long documented by Microsoft. The BootTime field of
    Diagnostics-Performance event 100 (milliseconds) is widely used but was not verified against Microsoft
    Learn for this release (unverified); if the field is missing the boot row says so.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 3650)]
    [int]$Days = 30,
    [ValidateRange(10, 7200)]
    [int]$SlowBootSeconds = 300,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([int]$Days)
    $since = (Get-Date).AddDays(-$Days)
    $rows = @()
    try {
        $rows += Get-WinEvent -FilterHashtable @{ LogName = 'System'; Id = 41, 1074, 6005, 6006, 6008, 1001; StartTime = $since } -ErrorAction Stop |
            Where-Object { $_.Id -ne 1001 -or $_.ProviderName -like '*WER-SystemErrorReporting*' -or $_.ProviderName -eq 'BugCheck' } |
            ForEach-Object {
                [pscustomobject]@{ Time = $_.TimeCreated; Provider = $_.ProviderName; Id = $_.Id; BootMs = $null
                    Message = if ($_.Message) { (($_.Message -split "`r?`n") | Where-Object { $_ })[0..1] -join ' ' } else { '' } }
            }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw }
    }
    try {
        $rows += Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-Diagnostics-Performance/Operational'; Id = 100; StartTime = $since } -ErrorAction Stop |
            ForEach-Object {
                $data = ([xml]$_.ToXml()).Event.EventData.Data
                $boot = $data | Where-Object { $_.Name -eq 'BootTime' } | Select-Object -First 1
                [pscustomobject]@{ Time = $_.TimeCreated; Provider = $_.ProviderName; Id = 100
                    BootMs = if ($boot) { [double]$boot.'#text' } else { $null }; Message = 'Boot performance record' }
            }
    } catch {
        if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') {
            $rows += [pscustomobject]@{ Time = $null; Provider = 'Diagnostics-Performance'; Id = -1; BootMs = $null; Message = "Boot timing log not readable: $($_.Exception.Message)" }
        }
    }
    $rows
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $rows = @(if ($isLocal) { & $probe $Days } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $Days -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Time = $null; Event = 'Reachable'; EventId = $null; Status = 'UNKNOWN'; Detail = $_.Exception.Message; Fix = 'Check WinRM and permissions.' }
        continue
    }
    $unexpected = 0
    foreach ($row in ($rows | Sort-Object { if ($_.Time) { [datetime]$_.Time } else { [datetime]::MinValue } })) {
        $eventName = ''; $status = 'OK'; $fix = ''; $detail = $row.Message
        switch ($row.Id) {
            41 { $eventName = 'Unclean restart (Kernel-Power)'; $status = 'CRITICAL'; $unexpected++; $fix = 'If no bugcheck follows: check power, the hypervisor host log and hardware event log (iLO/iDRAC).' }
            6008 { $eventName = 'Previous shutdown was unexpected'; $status = 'CRITICAL'; $fix = 'Match it with Kernel-Power 41 and BugCheck 1001.' }
            1001 { $eventName = 'Blue screen (bugcheck)'; $status = 'CRITICAL'; $fix = 'Analyse the dump in C:\Windows\Minidump or MEMORY.DMP; update the named driver.' }
            1074 { $eventName = 'Planned restart or shutdown'; $status = 'OK' }
            6005 { $eventName = 'Boot (event log started)'; $status = 'OK' }
            6006 { $eventName = 'Clean shutdown (event log stopped)'; $status = 'OK' }
            100 {
                $eventName = 'Boot duration'
                if ($null -eq $row.BootMs) { $status = 'UNKNOWN'; $detail = 'BootTime field not found in event 100.' }
                else {
                    $seconds = [math]::Round($row.BootMs / 1000, 0)
                    $detail = "Boot took $seconds seconds"
                    if ($seconds -ge $SlowBootSeconds) { $status = 'WARN'; $fix = 'Slow boot: check Group Policy processing, startup services, pending updates and storage latency.' }
                }
            }
            -1 { $eventName = 'Boot duration'; $status = 'UNKNOWN'; $fix = 'Run elevated to read the Diagnostics-Performance log.' }
        }
        [pscustomobject]@{ Computer = $computer; Time = $row.Time; Event = $eventName; EventId = $row.Id; Status = $status; Detail = $detail; Fix = $fix }
    }
    [pscustomobject]@{ Computer = $computer; Time = Get-Date; Event = "Summary: unclean restarts in $Days days"; EventId = $null
        Status = if ($unexpected -eq 0) { 'OK' } elseif ($unexpected -eq 1) { 'WARN' } else { 'CRITICAL' }; Detail = "$unexpected"
        Fix = if ($unexpected -gt 1) { 'Repeated unclean restarts: treat as a hardware, driver or host problem.' } else { '' } }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Restarts and shutdowns' -PreContent "<h1>Restarts and shutdowns (last $Days days)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
