<#
.SYNOPSIS
    Checks the services and free disk space every domain controller needs.

.DESCRIPTION
    Read-only. For each DC it checks that these services are running: NTDS, ADWS, Netlogon, kdc,
    DFSR, W32Time, IsmServ, LanmanServer, LanmanWorkstation, SamSs, RpcSs and DNS (when the DNS
    Server role is installed). It also reports free space on each fixed disk and which volume holds
    the AD database (NTDS "DSA Database file" registry value), plus uptime.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER WarnFreePercent
    Free space below this is WARN. Default 20. Below half of it is CRITICAL.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDcServiceStatus.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: remote CIM read access on the DCs (local administrator or a delegated WMI right).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(5, 90)]
    [int]$WarnFreePercent = 20,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$required = 'NTDS', 'ADWS', 'Netlogon', 'kdc', 'DFSR', 'W32Time', 'IsmServ', 'LanmanServer', 'LanmanWorkstation', 'SamSs', 'RpcSs', 'DNS'
$area = 'Health'

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $services = @(Get-AdServiceState -ComputerName $dc -Name $required)
    }
    catch {
        Write-AdFinding -Area $area -Check 'Services' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'Cannot read the DC over CIM: check it is up, WinRM/DCOM is allowed and you have rights.'
        continue
    }
    foreach ($name in $required) {
        $service = $services | Where-Object { $_.Name -eq $name } | Select-Object -First 1
        if (-not $service) {
            if ($name -eq 'DNS') { Write-AdFinding -Area $area -Check 'Service DNS' -Target $dc -Status 'INFO' -Detail 'DNS Server role not installed.' }
            else { Write-AdFinding -Area $area -Check "Service $name" -Target $dc -Status 'CRITICAL' -Detail 'Not installed.' -Fix 'A core DC service is missing: check the AD DS role installation.' }
        }
        elseif ($service.State -ne 'Running') {
            Write-AdFinding -Area $area -Check "Service $name" -Target $dc -Status 'CRITICAL' -Detail "$($service.State), start mode $($service.StartMode)" -Fix "Start it (Start-Service $name on the DC) and read the System log for why it stopped."
        }
        else { Write-AdFinding -Area $area -Check "Service $name" -Target $dc -Status 'OK' -Detail 'Running' }
    }

    $ntdsVolume = ''
    try {
        $dit = Get-AdRegistryValue -ComputerName $dc -Key 'SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -Name 'DSA Database file' -Type String
        if ($dit) { $ntdsVolume = $dit.Substring(0, 2).ToUpperInvariant() }
    }
    catch { Write-Verbose "NTDS path unknown on $dc" }

    try {
        foreach ($disk in @(Get-CimInstance -ClassName Win32_LogicalDisk -ComputerName $dc -Filter 'DriveType=3' -ErrorAction Stop)) {
            if (-not $disk.Size) { continue }
            $free = [math]::Round(($disk.FreeSpace / $disk.Size) * 100, 1)
            $label = if ($disk.DeviceID -eq $ntdsVolume) { "Disk $($disk.DeviceID) (AD database)" } else { "Disk $($disk.DeviceID)" }
            $status = if ($free -lt ($WarnFreePercent / 2)) { 'CRITICAL' } elseif ($free -lt $WarnFreePercent) { 'WARN' } else { 'OK' }
            Write-AdFinding -Area $area -Check $label -Target $dc -Status $status -Detail ("{0}% free ({1:N1} GB)" -f $free, ($disk.FreeSpace / 1GB)) -Fix $(if ($status -ne 'OK') { 'Free space; AD stops accepting writes when the database volume is nearly full. Do not delete log files by hand.' } else { '' })
        }
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ComputerName $dc -ErrorAction Stop | Select-Object -First 1
        if ($os -and $os.LastBootUpTime) {
            $days = [int]((Get-Date) - $os.LastBootUpTime).TotalDays
            Write-AdFinding -Area $area -Check 'Uptime (days)' -Target $dc -Status $(if ($days -gt 60) { 'WARN' } else { 'OK' }) -Detail "$days" -Fix $(if ($days -gt 60) { 'A long uptime usually means monthly updates are not being installed.' } else { '' })
        }
    }
    catch { Write-AdFinding -Area $area -Check 'Disks' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'Domain controller services and disks' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
