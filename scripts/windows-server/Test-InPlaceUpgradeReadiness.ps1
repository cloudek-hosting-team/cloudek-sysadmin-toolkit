<#
.SYNOPSIS
    Checks whether a server is a sensible candidate for an in-place upgrade to a newer Windows Server version.

.DESCRIPTION
    Read-only. Checks the things that most often block or spoil an in-place upgrade:
      - Is there a supported direct upgrade path from this version to the target?
      - Installation type (Server Core vs Desktop Experience) and edition
      - Free space on the system drive (Microsoft's absolute minimum is 32 GB) and memory
      - Pending reboot
      - Installed roles that need their own upgrade plan (domain controller, cluster, Hyper-V, RDS, ADCS, WSUS)
      - BitLocker on the OS volume (suspend it before upgrading)
      - Unsigned and non-Microsoft drivers
    The result is a checklist, not a guarantee. Always take a backup or snapshot and test on a copy first.

    Direct upgrade paths (installation media), from Microsoft Learn "Windows Server upgrade overview":
      2016 from 2012, 2012 R2
      2019 from 2012 R2, 2016
      2022 from 2016, 2019
      2025 from 2012 R2, 2016, 2019, 2022

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER TargetVersion
    Version you plan to upgrade to: 2016, 2019, 2022 or 2025. Default 2025.

.PARAMETER MinimumFreeGB
    Free space on the system drive that you want before starting. Default 40 (32 GB is the documented
    absolute minimum for a clean install; upgrades need room for the old installation as well).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-InPlaceUpgradeReadiness.ps1 -TargetVersion 2022

.EXAMPLE
    .\Test-InPlaceUpgradeReadiness.ps1 -ComputerName FS01, APP02 -TargetVersion 2025 -HtmlReport .\upgrade.html

.NOTES
    Rights: local administrator (Get-WindowsFeature and Get-BitLockerVolume need elevation).
    Upgrade paths and the 32 GB minimum were checked against Microsoft Learn (upgrade overview and hardware
    requirements pages) in December 2026. The Server Core / Desktop Experience rule (you cannot switch
    between them during an upgrade) and edition rules come from the same guidance but were not re-checked
    for this release. Role caveats are common practice, not an exhaustive list.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateSet('2016', '2019', '2022', '2025')]
    [string]$TargetVersion = '2025',
    [ValidateRange(20, 2048)]
    [int]$MinimumFreeGB = 40,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$buildToVersion = @{ 9200 = '2012'; 9600 = '2012 R2'; 14393 = '2016'; 17763 = '2019'; 20348 = '2022'; 26100 = '2025' }
$paths = @{
    '2016' = @('2012', '2012 R2')
    '2019' = @('2012 R2', '2016')
    '2022' = @('2016', '2019')
    '2025' = @('2012 R2', '2016', '2019', '2022')
}
$roleCaveats = @{
    'AD-Domain-Services'  = 'Domain controller: Microsoft recommends adding a new DC on the new OS and retiring this one instead of upgrading it.'
    'Failover-Clustering' = 'Cluster node: use Cluster OS Rolling Upgrade and drain the node first.'
    'Hyper-V'             = 'Hyper-V host: shut down or move VMs; update VM configuration versions after the upgrade.'
    'ADCS-Cert-Authority' = 'Certificate Authority: back up the CA database and key first; consider migrating instead.'
    'UpdateServices'      = 'WSUS: back up SUSDB and check the WSUS upgrade notes.'
    'Remote-Desktop-Services' = 'Remote Desktop Services: check licensing and RDS role upgrade order.'
}

$probe = {
    $cv = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $sysDrive = Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'"
    $roles = @()
    $allNames = @()
    $rolesError = ''
    try {
        $installedFeatures = @(Get-WindowsFeature | Where-Object { $_.Installed })
        $roles = @($installedFeatures | Where-Object { $_.FeatureType -eq 'Role' } | ForEach-Object { $_.Name })
        $allNames = @($installedFeatures | ForEach-Object { $_.Name })
    } catch { $rolesError = $_.Exception.Message }
    $bitlocker = ''
    try {
        $vol = Get-BitLockerVolume -MountPoint $env:SystemDrive
        $bitlocker = [string]$vol.ProtectionStatus
    } catch { $bitlocker = 'unknown' }
    $drivers = @(Get-CimInstance -ClassName Win32_PnPSignedDriver | Where-Object { $_.DeviceName })
    $pending = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
    [pscustomobject]@{
        Product          = $cv.ProductName
        EditionId        = $cv.EditionID
        InstallationType = $cv.InstallationType
        Build            = [int]$cv.CurrentBuild
        FreeGB           = [math]::Round($sysDrive.FreeSpace / 1GB, 1)
        MemoryGB         = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1)
        Roles            = $roles
        FeatureNames     = $allNames
        RolesError       = $rolesError
        BitLocker        = $bitlocker
        UnsignedDrivers  = @($drivers | Where-Object { $_.IsSigned -eq $false } | ForEach-Object { $_.DeviceName })
        ThirdPartyDrivers = @($drivers | Where-Object { $_.DriverProviderName -and $_.DriverProviderName -notmatch '^Microsoft' } | ForEach-Object { "$($_.DeviceName) ($($_.DriverProviderName) $($_.DriverVersion))" } | Sort-Object -Unique)
        PendingReboot    = $pending
    }
}

function ConvertTo-ResultRow {
    param($Computer, $Check, $Value, $Status, $Fix)
    [pscustomobject]@{ Computer = $Computer; Check = $Check; Value = $Value; Status = $Status; Fix = $Fix }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $data = if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop }
    } catch {
        ConvertTo-ResultRow $computer 'Reachable' $_.Exception.Message 'UNKNOWN' 'Check WinRM (Test-WSMan) and permissions.'
        continue
    }

    $source = $buildToVersion[[int]$data.Build]
    if (-not $source) {
        ConvertTo-ResultRow $computer 'Upgrade path' "Unknown build $($data.Build) ($($data.Product))" 'UNKNOWN' 'Check the upgrade path on Microsoft Learn.'
    } elseif ($source -eq $TargetVersion) {
        ConvertTo-ResultRow $computer 'Upgrade path' "Already on $source" 'OK' ''
    } elseif ($paths[$TargetVersion] -contains $source) {
        ConvertTo-ResultRow $computer 'Upgrade path' "$source -> $TargetVersion is a supported direct upgrade" 'OK' ''
    } else {
        ConvertTo-ResultRow $computer 'Upgrade path' "$source -> $TargetVersion is not a direct upgrade" 'CRITICAL' "Upgrade in steps (supported sources for $TargetVersion`: $($paths[$TargetVersion] -join ', ')) or migrate to a new server."
    }

    ConvertTo-ResultRow $computer 'Installation type and edition' "$($data.InstallationType), $($data.EditionId)" 'OK' 'Use media with the same installation type (Core or Desktop Experience) and the same or higher edition.'

    $status = if ($data.FreeGB -lt 32) { 'CRITICAL' } elseif ($data.FreeGB -lt $MinimumFreeGB) { 'WARN' } else { 'OK' }
    ConvertTo-ResultRow $computer 'Free space on system drive (GB)' $data.FreeGB $status $(if ($status -ne 'OK') { 'Free space first: run Get-DiskCleanupCandidates.ps1, or extend the volume.' } else { '' })

    $status = if ($data.MemoryGB -lt 2) { 'WARN' } else { 'OK' }
    ConvertTo-ResultRow $computer 'Memory (GB)' $data.MemoryGB $status $(if ($status -ne 'OK') { 'Desktop Experience needs at least 2 GB; most workloads need much more.' } else { '' })

    ConvertTo-ResultRow $computer 'Pending reboot' $data.PendingReboot $(if ($data.PendingReboot) { 'CRITICAL' } else { 'OK' }) $(if ($data.PendingReboot) { 'Restart and let pending updates finish before upgrading.' } else { '' })

    if ($data.RolesError) {
        ConvertTo-ResultRow $computer 'Installed roles' "Not readable: $($data.RolesError)" 'UNKNOWN' 'Run elevated on the server.'
    } else {
        ConvertTo-ResultRow $computer 'Installed roles' (@($data.Roles) -join ', ') 'OK' ''
        foreach ($role in @($data.FeatureNames)) {
            if ($roleCaveats.ContainsKey($role)) { ConvertTo-ResultRow $computer "Role needs a plan: $role" 'installed' 'WARN' $roleCaveats[$role] }
        }
    }

    $bitlockerOn = $data.BitLocker -eq 'On'
    ConvertTo-ResultRow $computer 'BitLocker on OS volume' $data.BitLocker $(if ($bitlockerOn) { 'WARN' } elseif ($data.BitLocker -eq 'unknown') { 'UNKNOWN' } else { 'OK' }) $(if ($bitlockerOn) { 'Suspend protection (Suspend-BitLocker -RebootCount 0) for the upgrade and have the recovery key ready.' } else { '' })

    $unsigned = @($data.UnsignedDrivers)
    ConvertTo-ResultRow $computer 'Unsigned drivers' $(if ($unsigned.Count) { $unsigned -join '; ' } else { 'none' }) $(if ($unsigned.Count) { 'CRITICAL' } else { 'OK' }) $(if ($unsigned.Count) { 'Replace with signed drivers from the vendor before upgrading.' } else { '' })

    $third = @($data.ThirdPartyDrivers)
    ConvertTo-ResultRow $computer 'Non-Microsoft drivers' "$($third.Count): $($third -join '; ')" $(if ($third.Count) { 'WARN' } else { 'OK' }) $(if ($third.Count) { 'Check the vendor supports each driver (storage, NIC, backup, antivirus filter) on the target version.' } else { '' })
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'In-place upgrade readiness' -PreContent "<h1>In-place upgrade readiness (target $TargetVersion)</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
