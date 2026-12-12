<#
.SYNOPSIS
    Lists certificates in the local machine store that expire soon or have already expired.

.DESCRIPTION
    Read-only. Scans Cert:\LocalMachine\My (and optionally other stores) and reports each
    certificate with days until expiry. Run it on a server, or remotely with Invoke-Command.

.PARAMETER WarnDays
    Flag certificates expiring within this many days. Default 45.

.PARAMETER Store
    Certificate store names under Cert:\LocalMachine. Default: My.

.EXAMPLE
    .\Get-CertificateExpiry.ps1 -WarnDays 60

.EXAMPLE
    Invoke-Command -ComputerName SRV01,SRV02 -FilePath .\Get-CertificateExpiry.ps1

.NOTES
    Status: syntax-checked and linted; run it on a test server first.
#>
[CmdletBinding()]
param(
    [int]$WarnDays = 45,
    [string[]]$Store = @('My')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$now = Get-Date
$rows = foreach ($storeName in $Store) {
    $path = "Cert:\LocalMachine\$storeName"
    if (-not (Test-Path -LiteralPath $path)) { continue }
    foreach ($cert in Get-ChildItem -LiteralPath $path) {
        $days = [int]($cert.NotAfter - $now).TotalDays
        $status = if ($days -lt 0) { 'EXPIRED' } elseif ($days -le $WarnDays) { 'EXPIRING' } else { 'OK' }
        [pscustomobject]@{
            Server     = $env:COMPUTERNAME
            Store      = $storeName
            Subject    = $cert.Subject
            Issuer     = $cert.Issuer
            Thumbprint = $cert.Thumbprint
            NotAfter   = $cert.NotAfter.ToString('yyyy-MM-dd')
            DaysLeft   = $days
            Status     = $status
        }
    }
}

$rows | Sort-Object DaysLeft | Format-Table -AutoSize -Wrap
$flagged = @($rows | Where-Object { $_.Status -ne 'OK' }).Count
Write-Host "$flagged certificate(s) expired or expiring within $WarnDays days."
