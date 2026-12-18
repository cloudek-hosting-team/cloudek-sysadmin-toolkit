<#
.SYNOPSIS
    Reports BitLocker status for every volume on one or many servers: protection on or off, suspended, encryption method and key protectors.

.DESCRIPTION
    Read-only. Never shows recovery passwords; it only reports which protector types exist.
      CRITICAL  protection is suspended on the OS volume (often left behind after patching or firmware updates),
                or a volume is encrypted but has no recovery password protector (no way back in if TPM fails)
      WARN      a fixed volume is not encrypted (only if -RequireEncryption is used), encryption is in progress,
                or an older method (AES-128 CBC, AES-256 CBC) is used
      OK        anything else
    Whether the recovery password is backed up to AD DS or Entra ID cannot be read from the server; check it there.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER RequireEncryption
    Treat any unencrypted fixed or OS volume as WARN. Without it, unencrypted volumes are reported as OK
    (many server estates rely on physical datacentre security instead).

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-BitLockerStatus.ps1 -ComputerName BRANCH-FS01, BRANCH-DC01 -RequireEncryption

.EXAMPLE
    .\Get-BitLockerStatus.ps1 | Format-Table MountPoint, Protection, VolumeStatus, Method, Protectors, Status

.NOTES
    Rights: local administrator. Needs the BitLocker feature (BitLocker module, Get-BitLockerVolume). On a
    server without the feature the result is UNKNOWN with a hint.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [switch]$RequireEncryption,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    if (-not (Get-Command -Name Get-BitLockerVolume -ErrorAction SilentlyContinue)) { throw 'BitLocker module not available (feature not installed).' }
    Get-BitLockerVolume | ForEach-Object {
        [pscustomobject]@{
            MountPoint   = $_.MountPoint
            VolumeType   = [string]$_.VolumeType
            Protection   = [string]$_.ProtectionStatus
            VolumeStatus = [string]$_.VolumeStatus
            Percent      = $_.EncryptionPercentage
            Method       = [string]$_.EncryptionMethod
            Protectors   = @($_.KeyProtector | ForEach-Object { [string]$_.KeyProtectorType })
        }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $vols = @(if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; MountPoint = ''; VolumeType = ''; Protection = ''; VolumeStatus = ''; Method = ''; Protectors = ''; Status = 'UNKNOWN'
            Fix = "$($_.Exception.Message) Install the BitLocker feature to manage it, or check WinRM." }
        continue
    }
    foreach ($v in $vols) {
        $protectors = @($v.Protectors)
        $encrypted = $v.VolumeStatus -ne 'FullyDecrypted'
        $status = 'OK'; $fix = @()
        if ($v.VolumeType -eq 'OperatingSystem' -and $encrypted -and $v.Protection -eq 'Off' -and $v.VolumeStatus -eq 'FullyEncrypted') {
            $status = 'CRITICAL'; $fix += 'Protection is suspended: the key is stored in the clear on disk. Run Resume-BitLocker -MountPoint ' + $v.MountPoint + '.'
        }
        if ($encrypted -and $protectors -notcontains 'RecoveryPassword') {
            $status = 'CRITICAL'; $fix += 'No recovery password protector. Add one (Add-BitLockerKeyProtector -RecoveryPasswordProtector) and back it up to AD DS or Entra ID.'
        }
        if ($v.VolumeStatus -match 'InProgress') {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += "Encryption or decryption in progress ($($v.Percent)%)."
        }
        if ($encrypted -and $v.Method -match '^Aes(128|256)$') {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += 'Uses AES-CBC. XTS-AES is the current default for fixed and OS drives; changing it needs decrypt and re-encrypt, so plan it.'
        }
        if (-not $encrypted -and $RequireEncryption -and $v.VolumeType -in 'OperatingSystem', 'Data') {
            $status = 'WARN'; $fix += 'Not encrypted. Enable BitLocker with a TPM protector and back up the recovery password first.'
        }
        [pscustomobject]@{ Computer = $computer; MountPoint = $v.MountPoint; VolumeType = $v.VolumeType; Protection = $v.Protection; VolumeStatus = $v.VolumeStatus
            Method = $v.Method; Protectors = ($protectors -join ', '); Status = $status; Fix = $fix -join ' ' }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'BitLocker status' -PreContent "<h1>BitLocker status</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
