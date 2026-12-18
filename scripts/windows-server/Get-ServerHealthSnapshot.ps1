<#
.SYNOPSIS
    One-screen health snapshot (CPU, memory, disks, stopped automatic services, uptime) for one or many servers.

.DESCRIPTION
    Read-only. For each server the script samples CPU load, reads free memory, free space on every
    fixed disk, automatic services that are not running, and time since the last boot. Every check
    gets a verdict:
      OK        nothing to do
      WARN      look at it today
      CRITICAL  look at it now
      UNKNOWN   the check could not run (never read UNKNOWN as healthy)
    A short fix hint is included for anything that is not OK.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers are reached with PowerShell remoting
    (WinRM) as the signed-in user; no credentials are stored or requested.

.PARAMETER ListPath
    Text file with one server name per line. Lines starting with # are ignored.

.PARAMETER CpuWarnPercent
    CPU load (average of three samples) that gives WARN. CRITICAL is at 95 percent. Default 85.

.PARAMETER MemoryWarnPercent
    Memory in use that gives WARN. CRITICAL is at 95 percent. Default 90.

.PARAMETER DiskWarnPercent
    Free space on a fixed disk below this gives WARN; below half of it gives CRITICAL. Default 15.

.PARAMETER UptimeWarnDays
    Uptime above this gives WARN (often means patches are installed but not active). Default 45.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-ServerHealthSnapshot.ps1

    Checks this server and prints one row per check.

.EXAMPLE
    .\Get-ServerHealthSnapshot.ps1 -ListPath .\servers.txt -HtmlReport .\health.html |
        Where-Object Status -ne 'OK'

    Checks every server in the list, saves an HTML report and shows only the problems.

.NOTES
    Rights: local administrator on each server is the simplest; a member of Remote Management Users
    can read most of it. Remote use needs WinRM (Enable-PSRemoting) on the target.
    Uses Get-CimInstance (Win32_Processor, Win32_OperatingSystem, Win32_LogicalDisk, Win32_Service).
    Tested: parsed and linted with PSScriptAnalyzer on macOS and tested with stubbed cmdlets.
    Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string]$ListPath,
    [ValidateRange(1, 100)]
    [int]$CpuWarnPercent = 85,
    [ValidateRange(1, 100)]
    [int]$MemoryWarnPercent = 90,
    [ValidateRange(1, 100)]
    [int]$DiskWarnPercent = 15,
    [ValidateRange(1, 3650)]
    [int]$UptimeWarnDays = 45,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ListPath) {
    $ComputerName = @(Get-Content -LiteralPath $ListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}

# Runs on the target. Returns raw numbers; the verdicts are decided on the machine running the script.
$probe = {
    $cpuSamples = for ($i = 0; $i -lt 3; $i++) {
        (Get-CimInstance -ClassName Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
        if ($i -lt 2) { Start-Sleep -Seconds 1 }
    }
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $disks = @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
            [pscustomobject]@{ Drive = $_.DeviceID; SizeGB = [math]::Round($_.Size / 1GB, 1); FreeGB = [math]::Round($_.FreeSpace / 1GB, 1) }
        })
    $stopped = @(Get-CimInstance -ClassName Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" |
            Where-Object { $_.Name -notmatch '^(gupdate|edgeupdate|MapsBroker|RemoteRegistry|sppsvc|tiledatamodelsvc|WbioSrvc|CDPSvc|ShellHWDetection)$' -and $_.Name -notmatch '_[0-9a-f]{4,}$' } |
            ForEach-Object { $_.Name })
    [pscustomobject]@{
        Cpu         = [math]::Round(($cpuSamples | Measure-Object -Average).Average, 0)
        MemTotalKB  = [double]$os.TotalVisibleMemorySize
        MemFreeKB   = [double]$os.FreePhysicalMemory
        LastBoot    = $os.LastBootUpTime
        Caption     = $os.Caption
        Disks       = $disks
        StoppedAuto = $stopped
    }
}

function Get-Verdict {
    param([double]$Value, [double]$Warn, [double]$Critical, [switch]$LowerIsWorse)
    if ($LowerIsWorse) {
        if ($Value -lt $Critical) { return 'CRITICAL' }
        if ($Value -lt $Warn) { return 'WARN' }
        return 'OK'
    }
    if ($Value -ge $Critical) { return 'CRITICAL' }
    if ($Value -ge $Warn) { return 'WARN' }
    'OK'
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $data = if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Check = 'Reachable'; Value = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check the name, DNS, firewall and that WinRM is enabled (Test-WSMan).' }
        continue
    }

    $status = Get-Verdict -Value $data.Cpu -Warn $CpuWarnPercent -Critical 95
    [pscustomobject]@{ Computer = $computer; Check = 'CPU load %'; Value = $data.Cpu; Status = $status
        Fix = if ($status -ne 'OK') { 'Find the busy process: Get-Process | Sort-Object CPU -Descending | Select-Object -First 10.' } else { '' } }

    $memUsed = if ($data.MemTotalKB -gt 0) { [math]::Round(100 * (1 - $data.MemFreeKB / $data.MemTotalKB), 0) } else { $null }
    $status = if ($null -eq $memUsed) { 'UNKNOWN' } else { Get-Verdict -Value $memUsed -Warn $MemoryWarnPercent -Critical 95 }
    [pscustomobject]@{ Computer = $computer; Check = 'Memory in use %'; Value = $memUsed; Status = $status
        Fix = if ($status -ne 'OK') { 'Find the largest working sets: Get-Process | Sort-Object WS -Descending | Select-Object -First 10.' } else { '' } }

    foreach ($disk in $data.Disks) {
        $freePct = if ($disk.SizeGB -gt 0) { [math]::Round(100 * $disk.FreeGB / $disk.SizeGB, 1) } else { 0 }
        $status = Get-Verdict -Value $freePct -Warn $DiskWarnPercent -Critical ($DiskWarnPercent / 2) -LowerIsWorse
        [pscustomobject]@{ Computer = $computer; Check = "Disk $($disk.Drive) free %"; Value = "$freePct ($($disk.FreeGB) of $($disk.SizeGB) GB)"; Status = $status
            Fix = if ($status -ne 'OK') { 'Run Get-DiskCleanupCandidates.ps1 to see what can be cleared safely.' } else { '' } }
    }

    $stopped = @($data.StoppedAuto)
    $status = if ($stopped.Count -eq 0) { 'OK' } elseif ($stopped.Count -le 2) { 'WARN' } else { 'CRITICAL' }
    [pscustomobject]@{ Computer = $computer; Check = 'Automatic services not running'; Value = ($stopped -join ', '); Status = $status
        Fix = if ($status -ne 'OK') { 'Check why each stopped: Get-WinEvent -FilterHashtable @{LogName=''System''; Id=7000,7009,7023,7031,7034} -MaxEvents 20.' } else { '' } }

    $uptimeDays = [math]::Round(((Get-Date) - [datetime]$data.LastBoot).TotalDays, 1)
    $status = Get-Verdict -Value $uptimeDays -Warn $UptimeWarnDays -Critical ($UptimeWarnDays * 2)
    [pscustomobject]@{ Computer = $computer; Check = 'Uptime days'; Value = $uptimeDays; Status = $status
        Fix = if ($status -ne 'OK') { 'Plan a restart in the next maintenance window so installed updates take effect.' } else { '' } }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Server health snapshot' -PreContent "<h1>Server health snapshot</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
