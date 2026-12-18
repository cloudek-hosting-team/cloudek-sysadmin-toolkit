<#
.SYNOPSIS
    Checks Windows Server Backup and Volume Shadow Copy (VSS) health and whether a restore is likely to work.

.DESCRIPTION
    Read-only. Answers "if this server died tonight, could we restore it?" for servers that use Windows Server
    Backup, and checks the VSS plumbing that every backup product (Veeam, Azure Backup/MARS, Commvault and others)
    depends on:
      - Windows Server Backup: last backup result, last successful backup age, number of restore points (versions),
        next scheduled backup and whether a policy exists (Get-WBSummary, Get-WBPolicy)
      - VSS writers: any writer not in state [1] Stable (vssadmin list writers)
      - Shadow copies: count and newest per volume (Win32_ShadowCopy)
    Verdicts:
      CRITICAL  last backup failed, no successful backup within -MaxAgeHours * 2, or a VSS writer has failed
      WARN      last success older than -MaxAgeHours, fewer than -MinVersions restore points, no schedule
      UNKNOWN   Windows Server Backup is not installed (another product may be in use: check it there)
      OK        anything else

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER MaxAgeHours
    Age of the last successful backup that gives WARN. Default 26 (a daily job plus slack).

.PARAMETER MinVersions
    Fewest restore points you accept. Default 3.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-BackupReadiness.ps1 -ComputerName FS01, DC01

.EXAMPLE
    .\Get-BackupReadiness.ps1 -MaxAgeHours 170 -MinVersions 4 -HtmlReport .\backup.html

    For servers backed up weekly.

.NOTES
    Rights: local administrator (Backup Operators can read most of it; vssadmin needs elevation).
    Get-WBSummary is documented on Microsoft Learn, but its output properties are not listed there. The names used
    here (LastSuccessfulBackupTime, LastBackupResultHR, NumberOfVersions, NextBackupTime) are the ones the cmdlet
    returns in practice and are marked unverified. vssadmin output is parsed by the state number ([1] Stable), which
    is language independent; writer names and error text may be localized.
    A good result here is not a tested restore. Restore a file and, at least yearly, a whole server, to prove it.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 8760)]
    [int]$MaxAgeHours = 26,
    [ValidateRange(0, 1000)]
    [int]$MinVersions = 3,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    $wb = $null; $wbError = ''; $policy = $null
    if (Get-Command -Name Get-WBSummary -ErrorAction SilentlyContinue) {
        try {
            $s = Get-WBSummary
            $wb = [pscustomobject]@{
                LastSuccess = $s.LastSuccessfulBackupTime
                LastBackup  = $s.LastBackupTime
                LastHr      = [int64]$s.LastBackupResultHR
                Versions    = [int]$s.NumberOfVersions
                Next        = $s.NextBackupTime
            }
            $p = Get-WBPolicy -ErrorAction SilentlyContinue
            if ($p) {
                $policy = [pscustomobject]@{
                    Schedule = ((@($p.Schedule) | ForEach-Object { ([datetime]$_).ToString('HH:mm') }) -join ', ')
                    Targets  = ((@(Get-WBBackupTarget -Policy $p) | ForEach-Object { $_.Label }) -join ', ')
                    BareMetal = [bool](Get-WBBareMetalRecovery -Policy $p)
                }
            }
        } catch { $wbError = $_.Exception.Message }
    } else { $wbError = 'not installed' }

    $writers = @(); $writerError = ''
    try {
        $name = $null
        foreach ($line in (& vssadmin.exe list writers)) {
            if ($line -match "^\s*Writer name:\s*'(.+)'") { $name = $Matches[1]; continue }
            if ($name -and $line -match '\[(\d+)\]\s*(.*)$') {
                $writers += [pscustomobject]@{ Writer = $name; State = [int]$Matches[1]; StateText = $Matches[2].Trim() }
                $name = $null
            }
        }
    } catch { $writerError = $_.Exception.Message }

    $shadows = @(Get-CimInstance -ClassName Win32_ShadowCopy -ErrorAction SilentlyContinue | Group-Object VolumeName | ForEach-Object {
            $newest = $_.Group | Sort-Object InstallDate -Descending | Select-Object -First 1
            [pscustomobject]@{ Volume = $_.Name; Count = $_.Count; Newest = $newest.InstallDate }
        })
    [pscustomobject]@{ Wb = $wb; WbError = $wbError; Policy = $policy; Writers = $writers; WriterError = $writerError; Shadows = $shadows }
}

function ConvertTo-ResultRow {
    param($Computer, $Check, $Value, $Status, $Fix)
    [pscustomobject]@{ Computer = $Computer; Check = $Check; Value = $Value; Status = $Status; Fix = $Fix }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $d = if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop }
    } catch {
        ConvertTo-ResultRow $computer 'Reachable' $_.Exception.Message 'UNKNOWN' 'Check WinRM (Test-WSMan).'
        continue
    }

    if ($d.WbError) {
        ConvertTo-ResultRow $computer 'Windows Server Backup' $d.WbError 'UNKNOWN' 'If another backup product protects this server, check its console; otherwise this server may have no backup.'
    } else {
        $wb = $d.Wb
        $ageHours = if ($wb.LastSuccess -and ([datetime]$wb.LastSuccess).Year -gt 2000) { [math]::Round(((Get-Date) - [datetime]$wb.LastSuccess).TotalHours, 1) } else { $null }
        $status = if ($null -eq $ageHours -or $ageHours -ge 2 * $MaxAgeHours) { 'CRITICAL' } elseif ($ageHours -ge $MaxAgeHours) { 'WARN' } else { 'OK' }
        ConvertTo-ResultRow $computer 'Last successful backup' $(if ($null -ne $ageHours) { "$($wb.LastSuccess) ($ageHours hours ago)" } else { 'never' }) $status $(if ($status -ne 'OK') { 'Find out why backups stopped: Event Viewer > Applications and Services > Microsoft > Windows > Backup.' } else { '' })
        $hrText = '0x{0:X8}' -f $wb.LastHr
        ConvertTo-ResultRow $computer 'Last backup result' "$hrText at $($wb.LastBackup)" $(if ($wb.LastHr -eq 0) { 'OK' } else { 'CRITICAL' }) $(if ($wb.LastHr -ne 0) { "Last run failed with $hrText. Check target space and VSS writers below." } else { '' })
        ConvertTo-ResultRow $computer 'Restore points (versions)' $wb.Versions $(if ($wb.Versions -lt $MinVersions) { 'WARN' } else { 'OK' }) $(if ($wb.Versions -lt $MinVersions) { 'Few restore points: a problem noticed late may have no good copy left. Check target size and retention.' } else { '' })
        if ($d.Policy) {
            ConvertTo-ResultRow $computer 'Backup schedule and target' "At $($d.Policy.Schedule) to $($d.Policy.Targets); bare metal recovery: $($d.Policy.BareMetal)" $(if ($d.Policy.BareMetal) { 'OK' } else { 'WARN' }) $(if (-not $d.Policy.BareMetal) { 'Policy does not include bare metal recovery: a full server restore will be harder.' } else { '' })
        } else {
            ConvertTo-ResultRow $computer 'Backup schedule and target' 'no scheduled policy' 'WARN' 'Create a schedule (wbadmin enable backup or the Windows Server Backup console), or confirm another product backs up this server.'
        }
    }

    if ($d.WriterError) {
        ConvertTo-ResultRow $computer 'VSS writers' $d.WriterError 'UNKNOWN' 'Run elevated.'
    } else {
        $bad = @($d.Writers | Where-Object { $_.State -ne 1 })
        ConvertTo-ResultRow $computer 'VSS writers' $(if ($bad.Count) { ($bad | ForEach-Object { "$($_.Writer): [$($_.State)] $($_.StateText)" }) -join '; ' } else { "$(@($d.Writers).Count) writers stable" }) $(if ($bad.Count) { 'CRITICAL' } else { 'OK' }) $(if ($bad.Count) { 'Restart the service that owns the failed writer (or the server), then re-run the backup. vssadmin list writers shows the last error.' } else { '' })
    }

    foreach ($s in @($d.Shadows)) {
        ConvertTo-ResultRow $computer "Shadow copies $($s.Volume)" "$($s.Count), newest $($s.Newest)" 'OK' ''
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Backup readiness' -PreContent "<h1>Backup and VSS readiness</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
