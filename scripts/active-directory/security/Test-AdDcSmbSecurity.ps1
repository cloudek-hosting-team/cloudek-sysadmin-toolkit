<#
.SYNOPSIS
    Checks SMBv1 and SMB signing on every domain controller.

.DESCRIPTION
    Read-only. Reads MSFT_SmbServerConfiguration over CIM on each DC:
      EnableSMB1Protocol        true  = CRITICAL (SMBv1 is deprecated and was abused by WannaCry
                                        via MS17-010)
      RequireSecuritySignature  false = CRITICAL on a DC (unsigned SMB allows relay to SYSVOL and
                                        NETLOGON; the Default Domain Controllers Policy requires it)
      EncryptData               reported as INFO.
    For member servers use scripts/windows-server/Get-SmbSecurityStatus.ps1.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdDcSmbSecurity.ps1

.NOTES
    Minimum rights: remote CIM read access on the DCs (local administrator).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $config = Get-CimInstance -Namespace 'root/Microsoft/Windows/SMB' -ClassName 'MSFT_SmbServerConfiguration' -ComputerName $dc -ErrorAction Stop | Select-Object -First 1
    }
    catch {
        Write-AdFinding -Area 'Security' -Check 'SMB server configuration' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message
        continue
    }
    $smb1 = [bool](Get-AdValue $config 'EnableSMB1Protocol')
    Write-AdFinding -Area 'Security' -Check 'SMBv1 server' -Target $dc -Status $(if ($smb1) { 'CRITICAL' } else { 'OK' }) -Detail "EnableSMB1Protocol=$smb1" -Fix $(if ($smb1) { 'Find SMBv1 clients (AuditSmb1Access), then remove the SMB1 feature: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.' } else { '' })
    $signing = [bool](Get-AdValue $config 'RequireSecuritySignature')
    Write-AdFinding -Area 'Security' -Check 'SMB signing required' -Target $dc -Status $(if ($signing) { 'OK' } else { 'CRITICAL' }) -Detail "RequireSecuritySignature=$signing" -Fix $(if (-not $signing) { 'Set "Microsoft network server: Digitally sign communications (always)" to Enabled in the Default Domain Controllers Policy.' } else { '' })
    Write-AdFinding -Area 'Security' -Check 'SMB encryption' -Target $dc -Status 'INFO' -Detail "EncryptData=$([bool](Get-AdValue $config 'EncryptData'))"
}

Export-AdReport -InputObject $results -Title 'SMB security on domain controllers' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
