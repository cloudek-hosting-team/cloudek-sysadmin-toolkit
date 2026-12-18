<#
.SYNOPSIS
    Dry run: shows how much space the usual cleanup targets use on a server, and how to clear each one safely. Deletes nothing.

.DESCRIPTION
    Read-only by design. This script never deletes, moves or compresses anything; it measures and advises.
    For each location it reports the size and file count of files older than the age you set, and the safe way to
    clear it:
      - Windows temp and user temp folders
      - Windows Update download cache (SoftwareDistribution\Download)
      - CBS and DISM logs, Windows Error Reporting queues, memory dumps
      - IIS log files older than -LogDays
      - Recycle Bin on the system drive
      - user profiles not used for -ProfileDays days (count only; measuring them is slow)
      - optionally the component store (WinSxS) via DISM /AnalyzeComponentStore
    Verdict: WARN when a location holds more than -WarnGB of candidates, OK otherwise.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER OlderThanDays
    Only count temp, cache and dump files older than this. Default 7.

.PARAMETER LogDays
    Only count IIS log files older than this. Default 30.

.PARAMETER ProfileDays
    Profiles unused for this many days are listed. Default 180.

.PARAMETER WarnGB
    Size in GB above which a location is WARN. Default 1.

.PARAMETER AnalyzeComponentStore
    Also run DISM /Online /Cleanup-Image /AnalyzeComponentStore (read-only, can take several minutes).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-DiskCleanupCandidates.ps1

.EXAMPLE
    .\Get-DiskCleanupCandidates.ps1 -ComputerName WEB01 -LogDays 14 -AnalyzeComponentStore -HtmlReport .\cleanup.html

.NOTES
    Rights: local administrator (to read other users' temp folders, WER and SoftwareDistribution).
    Scanning large folders can take minutes on busy servers. Files that are in use are counted but may not be
    removable. Never delete C:\Windows\Installer or WinSxS by hand; use the commands in the Fix column.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(0, 3650)]
    [int]$OlderThanDays = 7,
    [ValidateRange(0, 3650)]
    [int]$LogDays = 30,
    [ValidateRange(1, 3650)]
    [int]$ProfileDays = 180,
    [ValidateRange(0.1, 1000)]
    [double]$WarnGB = 1,
    [switch]$AnalyzeComponentStore,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([int]$OlderThanDays, [int]$LogDays, [int]$ProfileDays, [bool]$AnalyzeComponentStore)
    $win = $env:SystemRoot
    $sys = $env:SystemDrive
    $locations = @(
        @{ Name = 'Windows temp'; Paths = @("$win\Temp"); Days = $OlderThanDays; Fix = 'Safe to delete files older than a few days. Disk Cleanup or Storage Sense can do it.' }
        @{ Name = 'User temp folders'; Paths = @(Get-ChildItem -Path "$sys\Users" -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' }); Days = $OlderThanDays; Fix = 'Ask users to sign out, then delete old files; on RDS hosts use a logoff script.' }
        @{ Name = 'Windows Update download cache'; Paths = @("$win\SoftwareDistribution\Download"); Days = $OlderThanDays; Fix = 'Stop wuauserv and bits, delete the contents of Download, start them again. Updates re-download if needed.' }
        @{ Name = 'CBS and DISM logs'; Paths = @("$win\Logs\CBS", "$win\Logs\DISM"); Days = $OlderThanDays; Fix = 'Old .log and .cab files can be deleted; keep the current CBS.log if you are troubleshooting.' }
        @{ Name = 'Windows Error Reporting'; Paths = @("$env:ProgramData\Microsoft\Windows\WER"); Days = $OlderThanDays; Fix = 'Delete old reports in ReportArchive and ReportQueue, or use Disk Cleanup (System error reports).' }
        @{ Name = 'Memory dumps'; Paths = @("$win\MEMORY.DMP", "$win\Minidump", "$win\LiveKernelReports"); Days = $OlderThanDays; Fix = 'Copy any dump you still need to analyse, then delete.' }
        @{ Name = 'IIS logs'; Paths = @("$sys\inetpub\logs\LogFiles"); Days = $LogDays; Fix = 'Archive to a log server or compress, then delete; consider a scheduled task to keep N days.' }
        @{ Name = 'Recycle Bin (system drive)'; Paths = @("$sys\`$Recycle.Bin"); Days = 0; Fix = 'Empty it with Clear-RecycleBin -DriveLetter C (after checking nothing is needed).' }
    )
    foreach ($loc in $locations) {
        $cutoff = (Get-Date).AddDays(-$loc.Days)
        $bytes = 0; $count = 0; $errors = 0
        foreach ($p in $loc.Paths) {
            if (-not (Test-Path -LiteralPath $p)) { continue }
            $item = Get-Item -LiteralPath $p -Force
            $files = if ($item.PSIsContainer) { Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue -ErrorVariable scanErr; $errors += @($scanErr).Count } else { @($item) }
            foreach ($f in $files) {
                if ($f.LastWriteTime -lt $cutoff) { $bytes += $f.Length; $count++ }
            }
        }
        [pscustomobject]@{ Location = $loc.Name; Paths = ($loc.Paths -join '; '); SizeGB = [math]::Round($bytes / 1GB, 2); Files = $count; Unreadable = $errors; Fix = $loc.Fix }
    }
    $old = @(Get-CimInstance -ClassName Win32_UserProfile | Where-Object { -not $_.Special -and -not $_.Loaded -and $_.LastUseTime -and $_.LastUseTime -lt (Get-Date).AddDays(-$ProfileDays) })
    [pscustomobject]@{ Location = "User profiles unused for $ProfileDays days"; Paths = (($old | ForEach-Object { $_.LocalPath }) -join '; '); SizeGB = $null; Files = $old.Count; Unreadable = 0
        Fix = 'Remove through System Properties > User Profiles or Remove-CimInstance on the Win32_UserProfile object, never by deleting the folder.' }
    if ($AnalyzeComponentStore) {
        $out = & dism.exe /Online /Cleanup-Image /AnalyzeComponentStore 2>&1
        $recommended = ($out | Where-Object { "$_" -match 'Cleanup Recommended\s*:\s*(\w+)' } | Select-Object -First 1)
        [pscustomobject]@{ Location = 'Component store (WinSxS)'; Paths = "$win\WinSxS"; SizeGB = $null; Files = $null; Unreadable = 0
            Fix = "DISM says: $(if ($recommended) { "$recommended".Trim() } else { ($out | Select-Object -Last 3) -join ' ' }). Clean with DISM /Online /Cleanup-Image /StartComponentCleanup (never delete WinSxS files by hand)." }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    $arguments = @($OlderThanDays, $LogDays, $ProfileDays, [bool]$AnalyzeComponentStore)
    try {
        $rows = @(if ($isLocal) { & $probe @arguments } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $arguments -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Location = 'Reachable'; SizeGB = $null; Files = $null; Status = 'UNKNOWN'; Fix = $_.Exception.Message; Paths = '' }
        continue
    }
    foreach ($r in $rows) {
        $status = 'OK'
        if ($null -ne $r.SizeGB -and $r.SizeGB -ge $WarnGB) { $status = 'WARN' }
        if ($r.Location -like 'User profiles*' -and $r.Files -gt 0) { $status = 'WARN' }
        if ($r.Location -like 'Component store*' -and $r.Fix -match '(?i)Recommended\s*:\s*Yes') { $status = 'WARN' }
        $note = if ($r.Unreadable) { " ($($r.Unreadable) items could not be read; run elevated for a full count.)" } else { '' }
        [pscustomobject]@{ Computer = $computer; Location = $r.Location; SizeGB = $r.SizeGB; Files = $r.Files; Status = $status; Fix = if ($status -eq 'OK') { '' } else { "$($r.Fix)$note" }; Paths = $r.Paths }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Disk cleanup candidates' -PreContent "<h1>Disk cleanup candidates (dry run, nothing deleted)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
