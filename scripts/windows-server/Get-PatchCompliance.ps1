<#
.SYNOPSIS
    Patch compliance per server: OS build, last update installed, recent failed updates and, optionally, whether the latest cumulative update is present.

.DESCRIPTION
    Read-only. For each server the script reports:
      - OS build and revision (UBR) from the registry, for example 20348.2849
      - the most recent hotfix install date (Win32_QuickFixEngineering) and the days since then
      - failed or aborted installs from the Windows Update history in the last -Days days
      - whether the build is at least -MinimumBuild, or the KBs in -RequiredKB are installed

    The script does not contact Microsoft and does not install anything. The "latest cumulative update"
    changes every month, so you give it: look up the current KB and build for your OS on the
    Windows Server release information page on Microsoft Learn and pass -RequiredKB or -MinimumBuild.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER ListPath
    Text file with one server name per line. Lines starting with # are ignored.

.PARAMETER RequiredKB
    KB numbers that must be installed, for example KB5048654. A missing one is CRITICAL.

.PARAMETER MinimumBuild
    Minimum OS build as major.UBR per OS build number, for example 20348.2849 or 17763.6659,
    or several. Only the entry with the same major build as the server is compared.

.PARAMETER Days
    Window for failed update history and the WARN threshold for days since last patch. Default 35
    (CRITICAL at twice this).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-PatchCompliance.ps1 -ListPath .\servers.txt -MinimumBuild 20348.2849, 17763.6659

.EXAMPLE
    .\Get-PatchCompliance.ps1 -ComputerName WEB01 -RequiredKB KB5048654 -CsvPath .\patch.csv

.NOTES
    Rights: local administrator. Remote use needs WinRM.
    Uses HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion (CurrentBuild, UBR), Win32_QuickFixEngineering
    and the Windows Update Agent COM API (Microsoft.Update.Session, QueryHistory). Result codes follow the
    OperationResultCode enum on Microsoft Learn: 2 succeeded, 3 succeeded with errors, 4 failed, 5 aborted.
    Win32_QuickFixEngineering does not list every update type (for example some .NET or Defender updates),
    and the COM history can be empty if SoftwareDistribution was reset.
    The WUA COM API cannot always be used inside a remote session; that check then shows UNKNOWN.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string]$ListPath,
    [ValidatePattern('^KB\d{6,8}$')]
    [string[]]$RequiredKB,
    [ValidatePattern('^\d{4,6}\.\d{1,6}$')]
    [string[]]$MinimumBuild,
    [ValidateRange(1, 365)]
    [int]$Days = 35,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ListPath) {
    $ComputerName = @(Get-Content -LiteralPath $ListPath | ForEach-Object { $_.Trim() } | Where-Object { $_ -and -not $_.StartsWith('#') })
}

$probe = {
    param([int]$Days)
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $hotfixes = @(Get-CimInstance -ClassName Win32_QuickFixEngineering | ForEach-Object {
            # InstalledOn can be a DateTime or a US-format string (M/d/yyyy), depending on the provider.
            $installed = $null
            $raw = $_.InstalledOn
            if ($raw -is [datetime]) { $installed = $raw }
            elseif ($raw) {
                $parsed = [datetime]::MinValue
                foreach ($culture in [Globalization.CultureInfo]::InvariantCulture, [Globalization.CultureInfo]::CurrentCulture) {
                    if ([datetime]::TryParse([string]$raw, $culture, [Globalization.DateTimeStyles]::None, [ref]$parsed)) { $installed = $parsed; break }
                }
            }
            [pscustomobject]@{ KB = $_.HotFixID; InstalledOn = $installed; Description = $_.Description }
        })
    $history = $null
    $historyError = ''
    try {
        $session = New-Object -ComObject 'Microsoft.Update.Session'
        $searcher = $session.CreateUpdateSearcher()
        $count = $searcher.GetTotalHistoryCount()
        $since = (Get-Date).AddDays(-$Days)
        $history = @(if ($count -gt 0) {
                $searcher.QueryHistory(0, [math]::Min($count, 500)) |
                    Where-Object { $_.Date -ge $since -and $_.ResultCode -in 4, 5 } |
                    ForEach-Object { [pscustomobject]@{ Title = $_.Title; Date = $_.Date; ResultCode = $_.ResultCode; HResult = ('0x{0:X8}' -f $_.HResult) } }
            })
    } catch {
        $historyError = $_.Exception.Message
    }
    [pscustomobject]@{
        Product      = $cv.ProductName
        Build        = [string]$cv.CurrentBuild
        Ubr          = if ($cv.PSObject.Properties['UBR']) { [int]$cv.UBR } else { $null }
        HotFixes     = $hotfixes
        Failed       = $history
        HistoryError = $historyError
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $data = if ($isLocal) { & $probe $Days } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $Days -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Check = 'Reachable'; Value = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check WinRM (Test-WSMan) and permissions.' }
        continue
    }
    $buildText = if ($null -ne $data.Ubr) { "$($data.Build).$($data.Ubr)" } else { $data.Build }
    [pscustomobject]@{ Computer = $computer; Check = 'OS build'; Value = "$($data.Product) $buildText"; Status = 'OK'; Fix = '' }

    if ($MinimumBuild) {
        $target = $MinimumBuild | Where-Object { $_.Split('.')[0] -eq $data.Build } | Select-Object -First 1
        if (-not $target) {
            [pscustomobject]@{ Computer = $computer; Check = 'Minimum build'; Value = "No -MinimumBuild entry for build $($data.Build)"; Status = 'UNKNOWN'; Fix = 'Add the current build for this OS from the Windows Server release information page.' }
        } else {
            $ok = ($null -ne $data.Ubr) -and ($data.Ubr -ge [int]$target.Split('.')[1])
            [pscustomobject]@{ Computer = $computer; Check = 'Minimum build'; Value = "$buildText (needs $target)"; Status = if ($ok) { 'OK' } else { 'CRITICAL' }
                Fix = if ($ok) { '' } else { 'Install the latest cumulative update for this OS and restart.' } }
        }
    }

    foreach ($kb in $RequiredKB) {
        $found = @($data.HotFixes | Where-Object { $_.KB -eq $kb }).Count -gt 0
        [pscustomobject]@{ Computer = $computer; Check = "Required $kb"; Value = if ($found) { 'installed' } else { 'missing' }; Status = if ($found) { 'OK' } else { 'CRITICAL' }
            Fix = if ($found) { '' } else { "Install $kb (or a later cumulative update that replaces it) and restart." } }
    }

    $latest = $data.HotFixes | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1
    if ($latest) {
        $age = [math]::Floor(((Get-Date) - [datetime]$latest.InstalledOn).TotalDays)
        $status = if ($age -ge 2 * $Days) { 'CRITICAL' } elseif ($age -ge $Days) { 'WARN' } else { 'OK' }
        [pscustomobject]@{ Computer = $computer; Check = 'Days since last update'; Value = "$age ($($latest.KB) on $(([datetime]$latest.InstalledOn).ToString('yyyy-MM-dd')))"; Status = $status
            Fix = if ($status -ne 'OK') { 'This server has missed at least one monthly update. Check WSUS/Windows Update approval and run Windows Update.' } else { '' } }
    } else {
        [pscustomobject]@{ Computer = $computer; Check = 'Days since last update'; Value = 'No install dates found'; Status = 'UNKNOWN'; Fix = 'Check Windows Update history in Settings or sconfig.' }
    }

    if ($data.HistoryError) {
        [pscustomobject]@{ Computer = $computer; Check = 'Failed updates'; Value = "Update history not readable: $($data.HistoryError)"; Status = 'UNKNOWN'; Fix = 'Run the script locally on the server (the update COM API is often blocked in remote sessions).' }
    } else {
        $failed = @($data.Failed)
        [pscustomobject]@{ Computer = $computer; Check = "Failed updates (last $Days days)"; Value = if ($failed.Count) { ($failed | ForEach-Object { "$($_.Title) [$($_.HResult)]" }) -join '; ' } else { 'none' }
            Status = if ($failed.Count) { 'WARN' } else { 'OK' }
            Fix = if ($failed.Count) { 'Search the HResult code on Microsoft Learn; check free disk space and C:\Windows\Logs\CBS\CBS.log; DISM /Online /Cleanup-Image /RestoreHealth often fixes repeat failures.' } else { '' } }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Patch compliance' -PreContent "<h1>Patch compliance</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
