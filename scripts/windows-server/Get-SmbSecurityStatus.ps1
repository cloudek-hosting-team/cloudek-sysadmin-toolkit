<#
.SYNOPSIS
    Checks SMB1, SMB signing and SMB encryption settings on one or more Windows servers.

.DESCRIPTION
    Read-only. Reads the SMB server configuration. SMB1 enabled is reported as a problem and
    signing not required as something to review. Unreachable servers are reported as UNREACHABLE.

.PARAMETER ComputerName
    Servers to check. Default: this computer.

.EXAMPLE
    .\Get-SmbSecurityStatus.ps1 -ComputerName FS01, FS02

.NOTES
    Needs Windows with the SmbShare module and administrator rights; remote checks use CIM (WinRM).
    Status: linted and tested with stubbed cmdlets; not yet run against a live server.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($computer in $ComputerName) {
    $session = $null
    try {
        $arguments = @{}
        if ($computer -ne 'localhost') {
            $session = New-CimSession -ComputerName $computer
            $arguments.CimSession = $session
        }
        $smb = Get-SmbServerConfiguration @arguments
        $status = if ($smb.EnableSMB1Protocol) { 'SMB1 ENABLED' } elseif (-not $smb.RequireSecuritySignature) { 'REVIEW SIGNING' } else { 'OK' }
        [pscustomobject]@{
            Computer        = $computer
            Smb1Enabled     = $smb.EnableSMB1Protocol
            SigningRequired = $smb.RequireSecuritySignature
            EncryptData     = $smb.EncryptData
            Status          = $status
        }
    } catch {
        [pscustomobject]@{ Computer = $computer; Smb1Enabled = $null; SigningRequired = $null; EncryptData = $null; Status = "UNREACHABLE: $($_.Exception.Message)" }
    } finally {
        if ($session) { Remove-CimSession $session }
    }
}
