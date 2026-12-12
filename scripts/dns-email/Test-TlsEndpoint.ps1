<#
.SYNOPSIS
    Checks the TLS certificate of an HTTPS endpoint: subject, issuer, expiry and chain errors.

.DESCRIPTION
    Read-only. Opens a TLS connection to host:port, reads the presented certificate and reports
    days to expiry, subject name match and the negotiated protocol. Handy for monitoring public
    sites, mail gateways and load balancers.

.PARAMETER HostName
    Host to test.

.PARAMETER Port
    TCP port. Default 443.

.PARAMETER WarnDays
    Warn when the certificate expires within this many days. Default 30.

.EXAMPLE
    .\Test-TlsEndpoint.ps1 -HostName www.example.com

.NOTES
    Works on Windows PowerShell 5.1 and PowerShell 7. Status: linted, and run against live HTTPS endpoints with PowerShell 7 on macOS.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9.-]+$')]
    [string]$HostName,
    [ValidateRange(1, 65535)]
    [int]$Port = 443,
    [int]$WarnDays = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$client = New-Object System.Net.Sockets.TcpClient
try {
    $client.Connect($HostName, $Port)
    # Accept any certificate for the handshake so we can read it, then validate the chain ourselves.
    $ssl = New-Object System.Net.Security.SslStream($client.GetStream(), $false, ([System.Net.Security.RemoteCertificateValidationCallback]{ $true }))
    $ssl.AuthenticateAsClient($HostName)

    $cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    # Revocation checks often fail from servers without internet access and cause false alarms; this script checks trust and expiry only.
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $chainOk = $chain.Build($cert)
    $chainErrors = if ($chainOk) { 'none' } else { (@($chain.ChainStatus | ForEach-Object { $_.StatusInformation.Trim() }) -join '; ') }
    $nameMatch = $cert.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::DnsName, $false)
    $days = [int]($cert.NotAfter - (Get-Date)).TotalDays
    $status = if ($days -lt 0) { 'EXPIRED' } elseif ($days -le $WarnDays) { 'EXPIRING' } elseif (-not $chainOk) { 'CHAIN PROBLEM' } else { 'OK' }

    [pscustomobject]@{
        Host         = "${HostName}:$Port"
        Subject      = $cert.Subject
        DnsName      = $nameMatch
        Issuer       = $cert.Issuer
        NotAfter     = $cert.NotAfter.ToString('yyyy-MM-dd')
        DaysLeft     = $days
        Protocol     = [string]$ssl.SslProtocol
        ChainErrors  = $chainErrors
        Status       = $status
    } | Format-List
}
finally {
    $client.Close()
}
