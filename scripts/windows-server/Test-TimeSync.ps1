<#
.SYNOPSIS
    Checks Windows Time on one or many servers: is the service running, where does it get time from, and how far off is the clock?

.DESCRIPTION
    Read-only. Clock drift breaks Kerberos sign-in (the default tolerance is five minutes), certificate checks,
    log correlation and cluster heartbeats. For each server the script reports:
      - W32Time service state and configured type (NT5DS = domain hierarchy, NTP = manual peers)
      - the current time source (w32tm /query /source); "Local CMOS Clock" or "Free-running System Clock"
        means it is not syncing with anything
      - the offset against a reference (the server's own source, or -ReferenceServer), measured with
        w32tm /stripchart
    Verdicts: CRITICAL if the offset is 5 minutes or more or the service is stopped; WARN if the offset is
    above -WarnSeconds or the source is the local clock; OK otherwise.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER ReferenceServer
    NTP server or domain controller to measure against, for example time.windows.com or DC01. Default: each
    server's own configured source.

.PARAMETER WarnSeconds
    Offset in seconds that gives WARN. Default 2.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-TimeSync.ps1 -ComputerName DC01, DC02, APP01

.EXAMPLE
    .\Test-TimeSync.ps1 -ReferenceServer time.windows.com -CsvPath .\time.csv

.NOTES
    Rights: any user can query; local administrator is simplest for remote use. Needs UDP 123 to the reference.
    w32tm output is parsed by pattern; the offset pattern (for example +00.0123456s) is language independent but
    the source text may be localized. The five-minute Kerberos default ("Maximum tolerance for computer clock
    synchronization") is long-standing Microsoft guidance but was not re-verified on Microsoft Learn for this release.
    In a domain, the PDC emulator of the forest root domain should sync from a reliable external source and
    every other machine from the domain hierarchy.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string]$ReferenceServer,
    [ValidateRange(1, 600)]
    [int]$WarnSeconds = 2,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([string]$Reference)
    $svc = Get-Service -Name W32Time -ErrorAction SilentlyContinue
    $type = (Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\W32Time\Parameters' -ErrorAction SilentlyContinue).Type
    $source = ((& w32tm.exe /query /source) | Where-Object { $_ } | Select-Object -First 1)
    if ($source) { $source = $source.Trim() }
    $target = $Reference
    if (-not $target -and $source -and $source -notmatch '(?i)cmos|free-running|vm ic time') { $target = ($source -split ',')[0] }
    $offset = $null; $offsetError = ''
    if ($target) {
        $chart = & w32tm.exe /stripchart "/computer:$target" /dataonly /samples:3 2>&1
        $values = @($chart | ForEach-Object { if ("$_" -match '([+-]\d+\.\d+)s\s*$') { [double]$Matches[1] } })
        if ($values.Count) { $offset = ($values | Measure-Object -Average).Average } else { $offsetError = (($chart | Select-Object -Last 2) -join ' ') }
    }
    $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
    [pscustomobject]@{
        Service     = if ($svc) { [string]$svc.Status } else { 'Not installed' }
        Type        = [string]$type
        Source      = [string]$source
        Reference   = [string]$target
        Offset      = $offset
        OffsetError = $offsetError
        IsDC        = $role -ge 4
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $d = if ($isLocal) { & $probe $ReferenceServer } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $ReferenceServer -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Service = ''; Type = ''; Source = ''; Reference = ''; OffsetSeconds = $null; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    $status = 'OK'; $fix = @()
    if ($d.Service -ne 'Running') { $status = 'CRITICAL'; $fix += 'Start the Windows Time service (Start-Service W32Time) and set it to Automatic.' }
    if ($d.Source -match '(?i)cmos|free-running') {
        if ($status -eq 'OK') { $status = 'WARN' }
        $fix += if ($d.IsDC) { 'This DC uses its own clock. Only the forest root PDC should use external NTP; others should use NT5DS.' } else { 'Not syncing. For a domain member run: w32tm /config /syncfromflags:domhier /update, then w32tm /resync.' }
    }
    if ($d.IsDC -and $d.Source -match '(?i)vm ic') {
        if ($status -eq 'OK') { $status = 'WARN' }
        $fix += 'This domain controller takes time from the Hyper-V host. Let it follow the domain hierarchy (or external NTP on the forest root PDC) instead.'
    }
    if ($null -ne $d.Offset) {
        $abs = [math]::Abs($d.Offset)
        if ($abs -ge 300) { $status = 'CRITICAL'; $fix += 'Offset of 5 minutes or more: Kerberos sign-in will fail. Fix the source and run w32tm /resync /force.' }
        elseif ($abs -gt $WarnSeconds) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += 'Clock is drifting. Check the source is reachable on UDP 123, and on VMs that host time sync is not fighting the domain.' }
    } elseif ($d.Reference) {
        if ($status -eq 'OK') { $status = 'UNKNOWN' }
        $fix += "Could not measure offset against $($d.Reference): $($d.OffsetError). Check UDP 123."
    }
    [pscustomobject]@{
        Computer      = $computer
        Service       = $d.Service
        Type          = $d.Type
        Source        = $d.Source
        Reference     = $d.Reference
        OffsetSeconds = if ($null -ne $d.Offset) { [math]::Round($d.Offset, 3) } else { $null }
        Status        = $status
        Fix           = $fix -join ' '
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Time sync' -PreContent "<h1>Time synchronisation</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
