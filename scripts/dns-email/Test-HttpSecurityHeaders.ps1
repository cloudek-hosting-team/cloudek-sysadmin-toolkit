<#
.SYNOPSIS
    Checks which common security headers an HTTPS page sends.

.DESCRIPTION
    Read-only. Requests the page once and reports each header as present or missing. Presence does
    not prove the value is strong, and not every site needs every header.

.PARAMETER Url
    HTTPS address to check.

.EXAMPLE
    .\Test-HttpSecurityHeaders.ps1 -Url https://www.example.com

.NOTES
    Works on Windows PowerShell 5.1 and PowerShell 7.
    Status: linted, tested with a stubbed response, and run against a live HTTPS page with PowerShell 7 on macOS.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^https://')]
    [string]$Url
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 20
$headers = 'Strict-Transport-Security', 'Content-Security-Policy', 'X-Content-Type-Options',
    'X-Frame-Options', 'Referrer-Policy', 'Permissions-Policy'

foreach ($header in $headers) {
    $present = $response.Headers.ContainsKey($header)
    [pscustomobject]@{
        Header = $header
        Status = if ($present) { 'present' } else { 'missing' }
        Value  = if ($present) { @($response.Headers[$header]) -join ', ' } else { '' }
    }
}
