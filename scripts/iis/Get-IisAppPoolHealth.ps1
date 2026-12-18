<#
.SYNOPSIS
    Shows the health of every IIS application pool: state, identity, recycling settings and its recent recycle, crash and rapid-fail history.

.DESCRIPTION
    Read-only. For each application pool the script reports state, .NET CLR version, pipeline mode, identity,
    periodic recycle interval, memory limits, idle timeout and rapid-fail protection, and counts the WAS
    (Windows Process Activation Service) events for that pool in the System log over the last -Hours:
      5002  pool disabled by rapid-fail protection
      5009  worker process terminated unexpectedly (crash)
      5010  worker process did not respond to a ping (hang)
      5011  worker process had a fatal communication error with WAS
      5013  worker process exceeded the shutdown time limit
      5074  recycle: periodic restart interval
      5077  recycle: private memory limit
      5079  recycle: configuration change
      5080  recycle: virtual memory limit
      5117  recycle: request limit or schedule
      5186  worker process shut down after idle timeout
    Verdicts:
      CRITICAL  pool Stopped (while a started site uses it), or rapid-fail (5002) happened
      WARN      crashes or hangs (5009, 5010, 5011, 5013), memory-limit recycles, a pool running as LocalSystem,
                or recycling more than -MaxRecyclesPerDay
      OK        anything else
    Recycles are only logged for the reasons set in recycling/logEventOnRecycle (IIS 10 default: Time, Requests,
    Schedule, Memory, IsapiUnhealthy, OnDemand, ConfigChange, PrivateMemory).

.PARAMETER ComputerName
    IIS servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER Hours
    How far back to read WAS events. Default 24.

.PARAMETER MaxRecyclesPerDay
    Recycles per 24 hours above which a pool is WARN. Default 4.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-IisAppPoolHealth.ps1 | Format-Table AppPool, State, Identity, Crashes, Recycles, Status -AutoSize

.EXAMPLE
    .\Get-IisAppPoolHealth.ps1 -ComputerName WEB01, WEB02 -Hours 168 -HtmlReport .\apppools.html

.NOTES
    Rights: local administrator on the IIS server. Needs the WebAdministration module (IIS Management Scripts and Tools).
    The logEventOnRecycle default was checked on Microsoft Learn (IIS configuration reference, recycling element).
    The WAS event ID meanings are widely documented but are not listed on that page and were not re-verified for this
    release (unverified); the pool name is matched in the event message text.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 8760)]
    [int]$Hours = 24,
    [ValidateRange(1, 1000)]
    [int]$MaxRecyclesPerDay = 4,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([int]$Hours)
    Import-Module WebAdministration
    $sites = @(Get-ChildItem IIS:\Sites | ForEach-Object {
            $site = $_
            $apps = @($site.applicationPool) + @(Get-WebApplication -Site $site.Name | ForEach-Object { $_.applicationPool })
            [pscustomobject]@{ Name = $site.Name; State = [string]$site.State; Pools = $apps }
        })
    $events = @()
    try {
        $events = @(Get-WinEvent -FilterHashtable @{ LogName = 'System'; ProviderName = 'Microsoft-Windows-WAS'; Id = 5002, 5009, 5010, 5011, 5013, 5074, 5077, 5079, 5080, 5117, 5186; StartTime = (Get-Date).AddHours(-$Hours) } -ErrorAction Stop |
                ForEach-Object { [pscustomobject]@{ Id = $_.Id; Message = [string]$_.Message } })
    } catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
    foreach ($pool in Get-ChildItem IIS:\AppPools) {
        $pm = $pool.processModel
        $rc = $pool.recycling.periodicRestart
        $pattern = "'$([regex]::Escape($pool.Name))'"
        $mine = @($events | Where-Object { $_.Message -match $pattern -or $_.Message -match "\b$([regex]::Escape($pool.Name))\b" })
        [pscustomobject]@{
            AppPool       = $pool.Name
            State         = [string]$pool.State
            Clr           = $pool.managedRuntimeVersion
            Pipeline      = [string]$pool.managedPipelineMode
            Identity      = if ($pm.identityType -eq 'SpecificUser') { $pm.userName } else { [string]$pm.identityType }
            RecycleMin    = [math]::Round(([timespan]$rc.time).TotalMinutes, 0)
            PrivateMemKB  = [int64]$rc.privateMemory
            IdleMin       = [math]::Round(([timespan]$pm.idleTimeout).TotalMinutes, 0)
            RapidFail     = [bool]$pool.failure.rapidFailProtection
            UsedByStarted = @($sites | Where-Object { $_.State -eq 'Started' -and $_.Pools -contains $pool.Name } | ForEach-Object { $_.Name })
            EventIds      = @($mine | ForEach-Object { $_.Id })
        }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $pools = @(if ($isLocal) { & $probe $Hours } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $Hours -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; AppPool = 'Reachable'; State = ''; Identity = ''; Settings = ''; RapidFail = $null; Crashes = $null; Recycles = $null; Status = 'UNKNOWN'; Fix = "$($_.Exception.Message) Needs IIS with the WebAdministration module." }
        continue
    }
    foreach ($p in $pools) {
        $ids = @($p.EventIds)
        $rapid = @($ids | Where-Object { $_ -eq 5002 }).Count
        $crashes = @($ids | Where-Object { $_ -in 5009, 5010, 5011, 5013 }).Count
        $memRecycles = @($ids | Where-Object { $_ -in 5077, 5080 }).Count
        $recycles = @($ids | Where-Object { $_ -in 5074, 5077, 5079, 5080, 5117 }).Count
        $perDay = $recycles / [math]::Max(1, $Hours / 24)
        $status = 'OK'; $fix = @()
        if ($p.State -ne 'Started' -and @($p.UsedByStarted).Count) { $status = 'CRITICAL'; $fix += "Pool is $($p.State) but used by started site(s) $(@($p.UsedByStarted) -join ', '): those sites return 503. Find the cause before starting it." }
        if ($rapid) { $status = 'CRITICAL'; $fix += 'Rapid-fail protection disabled this pool. Look for Application Error 1000 for w3wp.exe and fix the crash.' }
        if ($crashes) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += "$crashes crash/hang events. Capture a dump with DebugDiag or ProcDump on the next occurrence." }
        if ($memRecycles) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += "$memRecycles memory-limit recycles: a memory leak or a limit set too low." }
        if ($perDay -gt $MaxRecyclesPerDay) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += "Recycling about $([math]::Round($perDay, 1)) times a day: users lose sessions and caches. Check what triggers it." }
        if ($p.Identity -eq 'LocalSystem') { if ($status -eq 'OK') { $status = 'WARN' }; $fix += 'Runs as LocalSystem: a compromised site owns the server. Use ApplicationPoolIdentity or a dedicated account.' }
        [pscustomobject]@{
            Computer  = $computer
            AppPool   = $p.AppPool
            State     = $p.State
            Identity  = $p.Identity
            Settings  = "CLR $(if ($p.Clr) { $p.Clr } else { 'none' }), $($p.Pipeline), recycle every $($p.RecycleMin) min, private memory limit $($p.PrivateMemKB) KB, idle $($p.IdleMin) min"
            RapidFail = $p.RapidFail
            Crashes   = $crashes
            Recycles  = $recycles
            Status    = $status
            Fix       = $fix -join ' '
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'IIS application pool health' -PreContent "<h1>IIS application pool health (last $Hours hours)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
