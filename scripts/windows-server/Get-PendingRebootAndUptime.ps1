<#
.SYNOPSIS
    Shows uptime, last boot time and whether a reboot is pending for one or more servers.

.DESCRIPTION
    Read-only. A server that has not rebooted since patching is often still exposed, because many
    security updates only take effect after a restart. This script checks the common pending-reboot
    flags (Windows Update, Component Based Servicing, pending file rename) and reports uptime.

.PARAMETER ComputerName
    Servers to check. Default: the local computer.

.PARAMETER ListPath
    Text file with one server name per line (# comments allowed).

.EXAMPLE
    .\Get-PendingRebootAndUptime.ps1 -ListPath .\servers.txt

.NOTES
    Needs WinRM access for remote servers. Status: syntax-checked and linted; run it on a test server first.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @($env:COMPUTERNAME),
    [string]$ListPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ListPath) {
    $ComputerName = Get-Content -LiteralPath $ListPath |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') }
}

$check = {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $wu  = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'
    $cbs = Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'
    $pfr = $null -ne (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue)
    [pscustomobject]@{
        Server        = $env:COMPUTERNAME
        LastBoot      = $os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')
        UptimeDays    = [math]::Round(((Get-Date) - $os.LastBootUpTime).TotalDays, 1)
        PendingReboot = ($wu -or $cbs -or $pfr)
        Reason        = (@(if ($wu) { 'WindowsUpdate' }; if ($cbs) { 'CBS' }; if ($pfr) { 'FileRename' }) -join ',')
    }
}

$results = foreach ($computer in $ComputerName) {
    try {
        if ($computer -eq $env:COMPUTERNAME) { & $check }
        else { Invoke-Command -ComputerName $computer -ScriptBlock $check -ErrorAction Stop | Select-Object Server, LastBoot, UptimeDays, PendingReboot, Reason }
    }
    catch {
        [pscustomobject]@{ Server = $computer; LastBoot = ''; UptimeDays = $null; PendingReboot = 'UNREACHABLE (unknown, not safe)'; Reason = '' }
    }
}

$results | Format-Table -AutoSize
