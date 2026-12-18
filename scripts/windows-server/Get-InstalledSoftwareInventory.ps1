<#
.SYNOPSIS
    Inventories installed programs, Windows Server roles and features on one or many servers, and flags known-risky items.

.DESCRIPTION
    Read-only. Reads installed programs from the 64-bit and 32-bit Uninstall registry keys (faster and
    safer than Win32_Product, which can trigger MSI repairs) and installed roles and features with
    Get-WindowsFeature. Each row has a verdict:
      WARN      for features Microsoft has deprecated or that weaken security (SMB1, PowerShell 2.0,
                Telnet client, TFTP client) and for .NET Framework 4.5.2/4.6/4.6.1 (out of support)
      WARN      for programs matching -WatchList (your own patterns, for example old Java or 7-Zip)
      OK        everything else
    Useful before an upgrade, an audit, or when someone asks "what is on that box?".

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER WatchList
    Wildcard patterns for program names you want flagged, for example 'Java*8*', '*Flash*'.

.PARAMETER ProgramsOnly
    Skip roles and features.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-InstalledSoftwareInventory.ps1 -ComputerName APP01, APP02 -CsvPath .\software.csv

.EXAMPLE
    .\Get-InstalledSoftwareInventory.ps1 -WatchList '*Java*', '*WinRAR*' | Where-Object Status -ne 'OK'

.NOTES
    Rights: any user can read the Uninstall keys; Get-WindowsFeature needs administrator rights and the
    ServerManager module (Windows Server only). On a client OS the feature rows show UNKNOWN.
    Per-user installs (HKCU) are not included.
    Support for .NET Framework 4.5.2, 4.6 and 4.6.1 ended on 26 April 2022 per Microsoft's .NET Framework
    lifecycle announcement (not re-verified on Microsoft Learn for this release).
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string[]]$WatchList,
    [switch]$ProgramsOnly,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$riskyFeatures = @{
    'FS-SMB1'          = 'SMB1 is deprecated and was abused by WannaCry. Remove it: Uninstall-WindowsFeature FS-SMB1.'
    'PowerShell-V2'    = 'PowerShell 2.0 bypasses logging and AMSI. Remove it: Uninstall-WindowsFeature PowerShell-V2.'
    'Telnet-Client'    = 'Telnet sends everything in clear text. Use Test-NetConnection instead and remove it.'
    'TFTP-Client'      = 'TFTP has no authentication. Remove it unless a device needs it.'
    'Windows-Internal-Database' = 'Fine if WSUS or RDS needs it; otherwise check why it is installed.'
}

$probe = {
    param([bool]$ProgramsOnly)
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $programs = foreach ($key in $keys) {
        Get-ItemProperty -Path $key -ErrorAction SilentlyContinue |
            Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -and -not ($_.PSObject.Properties['SystemComponent'] -and $_.SystemComponent -eq 1) } |
            ForEach-Object {
                [pscustomobject]@{
                    Type        = 'Program'
                    Name        = $_.DisplayName
                    Version     = if ($_.PSObject.Properties['DisplayVersion']) { $_.DisplayVersion } else { '' }
                    Publisher   = if ($_.PSObject.Properties['Publisher']) { $_.Publisher } else { '' }
                    InstallDate = if ($_.PSObject.Properties['InstallDate']) { $_.InstallDate } else { '' }
                    Arch        = if ($key -like '*WOW6432Node*') { 'x86' } else { 'x64' }
                }
            }
    }
    $netRelease = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -Name Release -ErrorAction SilentlyContinue)
    $net = if ($netRelease) {
        [pscustomobject]@{ Type = 'Runtime'; Name = '.NET Framework 4.x release key'; Version = [string]$netRelease.Release; Publisher = 'Microsoft'; InstallDate = ''; Arch = '' }
    }
    $features = @()
    $featureError = ''
    if (-not $ProgramsOnly) {
        try {
            $features = @(Get-WindowsFeature | Where-Object { $_.Installed } | ForEach-Object {
                    [pscustomobject]@{ Type = [string]$_.FeatureType; Name = $_.Name; Version = ''; Publisher = 'Microsoft'; InstallDate = ''; Arch = $_.DisplayName }
                })
        } catch { $featureError = $_.Exception.Message }
    }
    [pscustomobject]@{ Items = @($programs) + @($net | Where-Object { $_ }) + $features; FeatureError = $featureError }
}

# .NET 4.x Release key values below 394802 (4.6.2) mean 4.6.1 or older (from Microsoft's version detection table).
$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $data = if ($isLocal) { & $probe ([bool]$ProgramsOnly) } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList ([bool]$ProgramsOnly) -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Type = ''; Name = 'Reachable'; Version = ''; Publisher = ''; InstallDate = ''; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    if ($data.FeatureError) {
        [pscustomobject]@{ Computer = $computer; Type = 'Feature'; Name = 'Roles and features'; Version = ''; Publisher = ''; InstallDate = ''; Status = 'UNKNOWN'; Fix = "Not readable: $($data.FeatureError). Run elevated on Windows Server." }
    }
    foreach ($item in @($data.Items)) {
        $status = 'OK'; $fix = ''
        if ($item.Type -ne 'Program' -and $item.Type -ne 'Runtime' -and $riskyFeatures.ContainsKey($item.Name)) {
            $status = 'WARN'; $fix = $riskyFeatures[$item.Name]
        }
        if ($item.Type -eq 'Runtime' -and [int]$item.Version -lt 394802) {
            $status = 'WARN'; $fix = '.NET Framework 4.6.1 or older is out of support. Install .NET Framework 4.8 or 4.8.1.'
        }
        if ($item.Type -eq 'Program' -and $WatchList) {
            foreach ($pattern in $WatchList) {
                if ($item.Name -like $pattern) { $status = 'WARN'; $fix = "Matches watch list pattern '$pattern'. Check it is still needed and patched."; break }
            }
        }
        [pscustomobject]@{ Computer = $computer; Type = $item.Type; Name = $item.Name; Version = $item.Version; Publisher = $item.Publisher; InstallDate = $item.InstallDate; Status = $status; Fix = $fix }
    }
}

$results = @($results | Sort-Object Computer, Type, Name)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Software and roles inventory' -PreContent "<h1>Software and roles inventory</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
