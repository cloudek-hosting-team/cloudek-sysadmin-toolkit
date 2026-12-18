<#
.SYNOPSIS
    Finds servers where the Print Spooler runs without a reason, and checks the Point and Print settings behind PrintNightmare-style attacks.

.DESCRIPTION
    Read-only. The Print Spooler runs by default on every Windows Server, and has been the route for several
    serious attacks (PrintNightmare CVE-2021-34527 and later). Microsoft recommends disabling it on domain
    controllers and on servers that do not print. For each server the script reports:
      - Spooler service state and start type, whether the server is a domain controller, whether the Print Server
        role is installed and how many printers are shared
      - Point and Print policy (HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint):
        NoWarningNoElevationOnInstall, UpdatePromptSettings, RestrictDriverInstallationToAdministrators
      - RegisterSpoolerRemoteRpcEndPoint (HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers): 2 = remote
        connections to the spooler are refused
    Verdicts:
      CRITICAL  spooler running on a domain controller; Point and Print set to install drivers without a warning or
                elevation prompt; RestrictDriverInstallationToAdministrators explicitly 0
      WARN      spooler running on a server with no shared printers and no Print Server role
      OK        anything else

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-PrintSpoolerExposure.ps1 -ComputerName (Get-ADDomainController -Filter *).HostName

.EXAMPLE
    .\Get-PrintSpoolerExposure.ps1 -ComputerName APP01, APP02 -CsvPath .\spooler.csv

.NOTES
    Rights: local administrator. Uses Get-Service, Get-Printer (PrintManagement module), Get-WindowsFeature and
    Win32_ComputerSystem.DomainRole (4 and 5 are domain controllers).
    The Point and Print value names and their safe values come from Microsoft's KB5005010 and KB5005652 guidance;
    they were not re-verified on Microsoft Learn for this release (unverified). A value that is not set means the
    secure default of current Windows updates applies.
    Disabling the spooler stops printing and some applications that render through it; test first. This script changes nothing.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    function Get-PolicyValue {
        param([string]$Path, [string]$Name)
        $props = Get-ItemProperty -LiteralPath $Path -ErrorAction SilentlyContinue
        if ($props -and $props.PSObject.Properties[$Name]) { return [int64]$props.$Name }
        $null
    }
    $svc = Get-Service -Name Spooler -ErrorAction SilentlyContinue
    $role = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
    $printRole = $null
    try { $printRole = [bool](Get-WindowsFeature -Name Print-Server -ErrorAction Stop).Installed } catch { $printRole = $null }
    $shared = $null
    try { $shared = @(Get-Printer -ErrorAction Stop | Where-Object { $_.Shared }).Count } catch { $shared = $null }
    $pnp = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint'
    [pscustomobject]@{
        SpoolerStatus  = if ($svc) { [string]$svc.Status } else { 'Not installed' }
        SpoolerStart   = if ($svc) { [string]$svc.StartType } else { '' }
        IsDC           = $role -ge 4
        PrintRole      = $printRole
        SharedPrinters = $shared
        NoWarning      = Get-PolicyValue $pnp 'NoWarningNoElevationOnInstall'
        UpdatePrompt   = Get-PolicyValue $pnp 'UpdatePromptSettings'
        RestrictDriver = Get-PolicyValue $pnp 'RestrictDriverInstallationToAdministrators'
        RemoteRpc      = Get-PolicyValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Printers' 'RegisterSpoolerRemoteRpcEndPoint'
    }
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
    $running = $d.SpoolerStatus -eq 'Running'
    $value = "$($d.SpoolerStatus) ($($d.SpoolerStart)); DC: $($d.IsDC); Print Server role: $($d.PrintRole); shared printers: $($d.SharedPrinters); remote RPC policy: $(if ($null -eq $d.RemoteRpc) { 'not set' } else { $d.RemoteRpc })"
    if ($running -and $d.IsDC) {
        ConvertTo-ResultRow $computer 'Print Spooler' $value 'CRITICAL' 'Domain controller: stop and disable the spooler (Stop-Service Spooler; Set-Service Spooler -StartupType Disabled), ideally through Group Policy.'
    } elseif ($running -and -not $d.PrintRole -and $d.SharedPrinters -eq 0) {
        ConvertTo-ResultRow $computer 'Print Spooler' $value 'WARN' 'Nothing is shared from this server. Disable the spooler unless an application needs it locally, or set RegisterSpoolerRemoteRpcEndPoint = 2 to refuse remote connections.'
    } else {
        ConvertTo-ResultRow $computer 'Print Spooler' $value 'OK' ''
    }

    $insecure = ($d.NoWarning -eq 1) -or ($d.UpdatePrompt -in 1, 2)
    ConvertTo-ResultRow $computer 'Point and Print prompts' "NoWarningNoElevationOnInstall=$($d.NoWarning); UpdatePromptSettings=$($d.UpdatePrompt)" $(if ($insecure) { 'CRITICAL' } else { 'OK' }) $(if ($insecure) { 'Drivers can be installed without a warning or elevation prompt. Set both values to 0 (or remove them) through Group Policy.' } else { '' })

    $restrictOff = $d.RestrictDriver -eq 0
    ConvertTo-ResultRow $computer 'Driver install restricted to admins' $(if ($null -eq $d.RestrictDriver) { 'not set (secure default)' } else { $d.RestrictDriver }) $(if ($restrictOff) { 'CRITICAL' } else { 'OK' }) $(if ($restrictOff) { 'Set RestrictDriverInstallationToAdministrators = 1 so only administrators can install printer drivers.' } else { '' })
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Print Spooler exposure' -PreContent "<h1>Print Spooler exposure</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
