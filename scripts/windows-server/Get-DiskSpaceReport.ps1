<#
.SYNOPSIS
    Reports free space on fixed disks and flags the ones running low.

.DESCRIPTION
    Read-only. Reads Win32_LogicalDisk (fixed disks). Unreachable servers are reported as
    UNREACHABLE. Volumes mounted without a drive letter are not listed.

.PARAMETER ComputerName
    Servers to check. Default: this computer.

.PARAMETER WarnPercentFree
    Flag disks with less than this percentage free. Default 15.

.EXAMPLE
    .\Get-DiskSpaceReport.ps1 -ComputerName FS01 -WarnPercentFree 20

.NOTES
    Remote checks use CIM (WinRM).
    Status: linted and tested with stubbed cmdlets; not yet run against a live server.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 99)]
    [int]$WarnPercentFree = 15
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($computer in $ComputerName) {
    try {
        $arguments = @{ ClassName = 'Win32_LogicalDisk'; Filter = 'DriveType=3' }
        if ($computer -ne 'localhost') { $arguments.ComputerName = $computer }
        foreach ($disk in @(Get-CimInstance @arguments)) {
            if (-not $disk.Size) { continue }
            $percent = [math]::Round(100 * $disk.FreeSpace / $disk.Size, 1)
            [pscustomobject]@{
                Computer    = $computer
                Drive       = $disk.DeviceID
                SizeGB      = [math]::Round($disk.Size / 1GB, 1)
                FreeGB      = [math]::Round($disk.FreeSpace / 1GB, 1)
                PercentFree = $percent
                Status      = if ($percent -lt $WarnPercentFree) { 'LOW' } else { 'OK' }
            }
        }
    } catch {
        [pscustomobject]@{ Computer = $computer; Drive = $null; SizeGB = $null; FreeGB = $null; PercentFree = $null; Status = "UNREACHABLE: $($_.Exception.Message)" }
    }
}
