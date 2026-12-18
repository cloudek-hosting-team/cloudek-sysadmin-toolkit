<#
.SYNOPSIS
    Checks IIS configuration backups and finds configuration drift: against a saved baseline, between servers in a farm, or since the last automatic history snapshot.

.DESCRIPTION
    Read-only by default. For each IIS server the script:
      - hashes applicationHost.config, administration.config and redirection.config
      - lists the newest backup in %windir%\system32\inetsrv\backup (Backup-WebConfiguration) and the newest
        automatic snapshot in the IIS configuration history folder (by default %SystemDrive%\inetpub\history)
      - shows which lines of applicationHost.config changed since the newest history snapshot
      - with -BaselinePath, compares the hashes with a baseline JSON saved earlier with -SaveBaselinePath
      - with several -ComputerName values, compares every server's applicationHost.config hash with the first one
        (farm members should usually match, apart from machine-specific bindings)
    Verdicts: WARN for any drift or no backup in -MaxBackupAgeDays; UNKNOWN if a file cannot be read; OK otherwise.

    -CreateBackup is the only option that changes anything: it runs Backup-WebConfiguration on each server to
    create a named backup. It supports -WhatIf and -Confirm, and the script does a dry run (no backup) unless you
    pass -CreateBackup.

.PARAMETER ComputerName
    IIS servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER BaselinePath
    JSON file saved earlier with -SaveBaselinePath.

.PARAMETER SaveBaselinePath
    Save the hashes of the first server to this JSON file (writes only that local file).

.PARAMETER MaxBackupAgeDays
    A server whose newest backup or history snapshot is older than this is WARN. Default 30.

.PARAMETER CreateBackup
    Create a configuration backup named cloudek-yyyyMMdd-HHmm on each server (changes state; honours -WhatIf).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-IisConfigDrift.ps1 -ComputerName WEB01, WEB02, WEB03

    Compares the three farm members with WEB01 and reports backup age. Changes nothing.

.EXAMPLE
    .\Test-IisConfigDrift.ps1 -SaveBaselinePath .\web01-iis.json
    .\Test-IisConfigDrift.ps1 -BaselinePath .\web01-iis.json

    Saves a known-good baseline after a change window, then checks for drift later.

.EXAMPLE
    .\Test-IisConfigDrift.ps1 -ComputerName WEB01 -CreateBackup -WhatIf

    Shows the backup that would be created, without creating it. Drop -WhatIf to create it.

.NOTES
    Rights: local administrator on each IIS server (the config folder is protected). -CreateBackup needs the
    WebAdministration module.
    The default backup folder (inetsrv\backup) and history folder (inetpub\history, configHistory on by default)
    are long-standing IIS behaviour but were not re-verified on Microsoft Learn for this release (unverified); the
    script reads the configured history path from system.applicationHost/configHistory when it can.
    The line diff ignores order changes only within identical lines; review the real files before acting.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'Medium')]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string]$BaselinePath,
    [string]$SaveBaselinePath,
    [ValidateRange(1, 3650)]
    [int]$MaxBackupAgeDays = 30,
    [switch]$CreateBackup,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    $config = Join-Path $env:windir 'System32\inetsrv\config'
    $hashes = foreach ($name in 'applicationHost.config', 'administration.config', 'redirection.config') {
        $path = Join-Path $config $name
        [pscustomobject]@{ File = $name; Hash = if (Test-Path -LiteralPath $path) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash } else { '' } }
    }
    $historyPath = Join-Path $env:SystemDrive 'inetpub\history'
    try {
        Import-Module WebAdministration -ErrorAction Stop
        $configured = (Get-WebConfigurationProperty -PSPath 'MACHINE/WEBROOT/APPHOST' -Filter 'system.applicationHost/configHistory' -Name path).Value
        if ($configured) { $historyPath = [Environment]::ExpandEnvironmentVariables($configured) }
    } catch { $null = $_ }
    $backupDir = Join-Path $env:windir 'System32\inetsrv\backup'
    $newestBackup = Get-ChildItem -LiteralPath $backupDir -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $newestHistory = Get-ChildItem -LiteralPath $historyPath -Directory -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    $changed = @()
    if ($newestHistory) {
        $old = Join-Path $newestHistory.FullName 'applicationHost.config'
        $new = Join-Path $config 'applicationHost.config'
        if ((Test-Path -LiteralPath $old) -and (Test-Path -LiteralPath $new)) {
            $changed = @(Compare-Object -ReferenceObject (Get-Content -LiteralPath $old) -DifferenceObject (Get-Content -LiteralPath $new) |
                    Select-Object -First 25 | ForEach-Object { "$(if ($_.SideIndicator -eq '=>') { '+' } else { '-' }) $($_.InputObject.Trim())" })
        }
    }
    [pscustomobject]@{
        Hashes        = @($hashes)
        Backup        = if ($newestBackup) { [pscustomobject]@{ Name = $newestBackup.Name; Time = $newestBackup.LastWriteTime } } else { $null }
        History       = if ($newestHistory) { [pscustomobject]@{ Name = $newestHistory.Name; Time = $newestHistory.LastWriteTime } } else { $null }
        HistoryPath   = $historyPath
        ChangedLines  = $changed
    }
}

$backupBlock = {
    param([string]$Name)
    Import-Module WebAdministration
    Backup-WebConfiguration -Name $Name | Out-Null
    $Name
}

function ConvertTo-ResultRow {
    param($Computer, $Check, $Value, $Status, $Fix)
    [pscustomobject]@{ Computer = $Computer; Check = $Check; Value = $Value; Status = $Status; Fix = $Fix }
}

$baseline = $null
if ($BaselinePath) { $baseline = @(Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json) }
$reference = $null
$backupName = 'cloudek-{0}' -f (Get-Date -Format 'yyyyMMdd-HHmm')

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $d = if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop }
    } catch {
        ConvertTo-ResultRow $computer 'Reachable' $_.Exception.Message 'UNKNOWN' 'Check WinRM and run as administrator.'
        continue
    }
    $hashes = @($d.Hashes)
    $appHost = ($hashes | Where-Object File -eq 'applicationHost.config').Hash
    if (-not $appHost) { ConvertTo-ResultRow $computer 'applicationHost.config' 'not readable' 'UNKNOWN' 'Run elevated on an IIS server.' }

    if ($SaveBaselinePath -and $computer -eq $ComputerName[0]) {
        $hashes | ConvertTo-Json | Set-Content -LiteralPath $SaveBaselinePath -Encoding UTF8
        ConvertTo-ResultRow $computer 'Baseline saved' $SaveBaselinePath 'OK' ''
    }

    if ($baseline) {
        foreach ($b in $baseline) {
            $now = ($hashes | Where-Object File -eq $b.File).Hash
            $same = $now -eq $b.Hash
            ConvertTo-ResultRow $computer "Baseline: $($b.File)" $(if ($same) { 'matches' } else { 'differs' }) $(if ($same) { 'OK' } else { 'WARN' }) $(if ($same) { '' } else { 'Changed since the baseline. Compare with the newest history snapshot to see what changed, and confirm it was a planned change.' })
        }
    }

    if ($ComputerName.Count -gt 1) {
        if ($null -eq $reference) { $reference = @{ Name = $computer; Hash = $appHost } }
        elseif ($appHost) {
            $same = $appHost -eq $reference.Hash
            ConvertTo-ResultRow $computer "Farm match with $($reference.Name)" $(if ($same) { 'identical' } else { 'different' }) $(if ($same) { 'OK' } else { 'WARN' }) $(if ($same) { '' } else { 'applicationHost.config differs from the first server. Expected only for machine-specific bindings; check with a diff tool or Shared Configuration.' })
        }
    }

    $newest = @($d.Backup, $d.History) | Where-Object { $_ } | Sort-Object { [datetime]$_.Time } -Descending | Select-Object -First 1
    $age = if ($newest) { [math]::Floor(((Get-Date) - [datetime]$newest.Time).TotalDays) } else { $null }
    ConvertTo-ResultRow $computer 'Newest backup' $(if ($d.Backup) { "$($d.Backup.Name) ($($d.Backup.Time))" } else { 'none in inetsrv\backup' }) $(if ($null -eq $age -or $age -gt $MaxBackupAgeDays) { 'WARN' } else { 'OK' }) $(if ($null -eq $age -or $age -gt $MaxBackupAgeDays) { 'Take a backup before the next change: run this script with -CreateBackup, or Backup-WebConfiguration -Name <name>.' } else { '' })
    ConvertTo-ResultRow $computer 'Newest history snapshot' $(if ($d.History) { "$($d.History.Name) ($($d.History.Time)) in $($d.HistoryPath)" } else { "none in $($d.HistoryPath)" }) 'OK' ''

    $lines = @($d.ChangedLines)
    if ($d.History) {
        ConvertTo-ResultRow $computer 'Changed since newest snapshot' $(if ($lines.Count) { $lines -join ' | ' } else { 'no line changes' }) $(if ($lines.Count) { 'WARN' } else { 'OK' }) $(if ($lines.Count) { 'Unsnapshotted change (first 25 lines shown). IIS snapshots on a timer, so a very recent planned change can show here.' } else { '' })
    }

    if ($CreateBackup) {
        if ($PSCmdlet.ShouldProcess($computer, "Create IIS configuration backup '$backupName'")) {
            try {
                $made = if ($isLocal) { & $backupBlock $backupName } else { Invoke-Command -ComputerName $computer -ScriptBlock $backupBlock -ArgumentList $backupName -ErrorAction Stop }
                ConvertTo-ResultRow $computer 'Backup created' $made 'OK' "Restore with Restore-WebConfiguration -Name $made if needed."
            } catch {
                ConvertTo-ResultRow $computer 'Backup created' $_.Exception.Message 'UNKNOWN' 'Backup failed; run elevated.'
            }
        }
    }
}

if (-not $CreateBackup) { Write-Verbose 'Dry run: no backup created. Use -CreateBackup (with -WhatIf to preview) to create one.' }
$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'IIS configuration drift' -PreContent "<h1>IIS configuration backups and drift</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
