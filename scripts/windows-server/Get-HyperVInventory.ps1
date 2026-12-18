<#
.SYNOPSIS
    Inventories Hyper-V hosts and their virtual machines, and flags old checkpoints, outdated configuration versions, replication problems and memory pressure.

.DESCRIPTION
    Read-only. For each host: logical processors, memory, free memory and VM counts. For each VM: state, generation,
    configuration version, CPU and memory, uptime, checkpoints, integration services and replication health.
      CRITICAL  replication health Critical, a VM in a failed or saved-critical state, host free memory below 5 percent
      WARN      checkpoints older than -CheckpointDays (they grow without limit and slow the disk), replication
                health Warning, integration services not up to date, VM configuration version lower than the
                host's default (features and support are limited), host free memory below 15 percent
      OK        anything else

.PARAMETER ComputerName
    Hyper-V hosts to check. Default: this computer. Remote hosts use PowerShell remoting (WinRM).

.PARAMETER CheckpointDays
    Checkpoints older than this give WARN. Default 7.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-HyperVInventory.ps1 -ComputerName HV01, HV02 -HtmlReport .\hyperv.html

.EXAMPLE
    .\Get-HyperVInventory.ps1 | Where-Object Status -ne 'OK' | Format-List Name, Status, Fix

.NOTES
    Rights: member of Hyper-V Administrators or local administrator on the host. Needs the Hyper-V PowerShell module
    on the host (Get-VMHost, Get-VM, Get-VMSnapshot, Get-VMReplication, Get-VMHostSupportedVersion).
    Get-VMHostSupportedVersion -Default exists on Windows Server 2016 and later; on older hosts the version check is skipped.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 3650)]
    [int]$CheckpointDays = 7,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    if (-not (Get-Command -Name Get-VM -ErrorAction SilentlyContinue)) { throw 'Hyper-V PowerShell module not found. Is this a Hyper-V host?' }
    $vmHost = Get-VMHost
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $defaultVersion = $null
    try { $defaultVersion = [string](Get-VMHostSupportedVersion -Default).Version } catch { $defaultVersion = $null }
    $vms = @(Get-VM | ForEach-Object {
            $vm = $_
            $snaps = @(Get-VMSnapshot -VM $vm -ErrorAction SilentlyContinue)
            $repl = $null
            try { $repl = Get-VMReplication -VM $vm -ErrorAction Stop } catch { $repl = $null }
            [pscustomobject]@{
                Name            = $vm.Name
                State           = [string]$vm.State
                Generation      = $vm.Generation
                Version         = [string]$vm.Version
                Cpu             = $vm.ProcessorCount
                MemoryGB        = [math]::Round($vm.MemoryAssigned / 1GB, 1)
                UptimeDays      = [math]::Round($vm.Uptime.TotalDays, 1)
                Checkpoints     = $snaps.Count
                OldestCheckpoint = if ($snaps.Count) { ($snaps | Sort-Object CreationTime | Select-Object -First 1).CreationTime } else { $null }
                IntegrationState = [string]$vm.IntegrationServicesState
                Replication     = if ($repl) { [string]$repl.Health } else { '' }
            }
        })
    [pscustomobject]@{
        Host           = [pscustomobject]@{ Lp = $vmHost.LogicalProcessorCount; MemoryGB = [math]::Round($os.TotalVisibleMemorySize / 1MB, 1); FreeGB = [math]::Round($os.FreePhysicalMemory / 1MB, 1); DefaultVersion = $defaultVersion }
        Vms            = $vms
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $d = if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Type = 'Host'; Name = $computer; State = ''; Detail = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check WinRM and that the Hyper-V module is installed.' }
        continue
    }
    $h = $d.Host
    $vms = @($d.Vms)
    $freePct = if ($h.MemoryGB -gt 0) { [math]::Round(100 * $h.FreeGB / $h.MemoryGB, 1) } else { 0 }
    $status = if ($freePct -lt 5) { 'CRITICAL' } elseif ($freePct -lt 15) { 'WARN' } else { 'OK' }
    $running = @($vms | Where-Object State -eq 'Running').Count
    [pscustomobject]@{ Computer = $computer; Type = 'Host'; Name = $computer; State = "$running of $($vms.Count) VMs running"
        Detail = "$($h.Lp) logical CPUs, $($h.MemoryGB) GB RAM, $($h.FreeGB) GB free ($freePct%), default VM version $($h.DefaultVersion)"; Status = $status
        Fix = if ($status -ne 'OK') { 'Host memory is tight: a VM restart or failover may not fit. Move or right-size VMs.' } else { '' } }

    foreach ($vm in $vms) {
        $status = 'OK'; $fix = @()
        if ($vm.State -match 'Critical|Failed') { $status = 'CRITICAL'; $fix += 'VM is in a critical state: usually storage is missing or full. Check the VM folder and the Hyper-V-VMMS event log.' }
        if ($vm.Replication -eq 'Critical') { $status = 'CRITICAL'; $fix += 'Replication is Critical: run Measure-VMReplication and resume or resynchronise.' }
        elseif ($vm.Replication -eq 'Warning') { if ($status -eq 'OK') { $status = 'WARN' }; $fix += 'Replication health Warning: check Measure-VMReplication.' }
        if ($vm.OldestCheckpoint -and ([datetime]$vm.OldestCheckpoint) -lt (Get-Date).AddDays(-$CheckpointDays)) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += "Has $($vm.Checkpoints) checkpoint(s), oldest $(([datetime]$vm.OldestCheckpoint).ToString('yyyy-MM-dd')). Checkpoints are not backups: delete them so the disks merge."
        }
        if ($vm.IntegrationState -and $vm.IntegrationState -notmatch 'Up to date') {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += "Integration services: $($vm.IntegrationState). Update them through Windows Update inside the guest."
        }
        if ($h.DefaultVersion -and $vm.Version -and ([version]$vm.Version -lt [version]$h.DefaultVersion)) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += "Configuration version $($vm.Version) is older than the host default $($h.DefaultVersion). Update-VMVersion (one way, VM must be off) once every host it may move to supports it."
        }
        [pscustomobject]@{ Computer = $computer; Type = 'VM'; Name = $vm.Name; State = $vm.State
            Detail = "Gen $($vm.Generation), v$($vm.Version), $($vm.Cpu) vCPU, $($vm.MemoryGB) GB, up $($vm.UptimeDays) d, $($vm.Checkpoints) checkpoints, replication: $(if ($vm.Replication) { $vm.Replication } else { 'none' })"
            Status = $status; Fix = $fix -join ' ' }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Hyper-V inventory' -PreContent "<h1>Hyper-V hosts and VMs</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
