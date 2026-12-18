<#
.SYNOPSIS
    Checks that the certificates bound to RDP, WinRM HTTPS and HTTP.sys (netsh http sslcert) exist, are valid and are not about to expire.

.DESCRIPTION
    Read-only. A renewed certificate is often installed but never re-bound, so the service keeps presenting
    the old one until it expires. This script follows each binding to the certificate it points at:
      - Remote Desktop: Win32_TSGeneralSetting.SSLCertificateSHA1Hash for RDP-Tcp
      - WinRM: HTTPS listeners (WSMan:\localhost\Listener, CertificateThumbprint)
      - HTTP.sys: every "netsh http show sslcert" binding (used by IIS, ADFS, WAP, WinRM, SQL Reporting and others)
    and looks the thumbprint up in LocalMachine\My, LocalMachine\Remote Desktop and LocalMachine\WebHosting.
      CRITICAL  certificate missing from the store, expired, or has no private key
      WARN      expires within -WarnDays, or is self-signed on a service users connect to
      OK        anything else
    For IIS site bindings in detail use ..\iis\Get-IisTlsBindingReport.ps1.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER WarnDays
    Days before expiry that give WARN. Default 30.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-ServiceCertificateBinding.ps1 -ComputerName RDGW01, ADFS01 -WarnDays 45

.EXAMPLE
    .\Test-ServiceCertificateBinding.ps1 | Where-Object Status -ne 'OK' | Format-List

.NOTES
    Rights: local administrator (the RDP setting and netsh need elevation).
    The netsh output is parsed by pattern (address:port and a 40-character hash), which should work on any
    display language, but was not tested on non-English Windows.
    Self-signed RDP certificates are normal on servers nobody connects to directly; WARN is a prompt to decide.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [ValidateRange(1, 365)]
    [int]$WarnDays = 30,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    $bindings = @()
    try {
        $rdp = Get-CimInstance -Namespace 'root\cimv2\TerminalServices' -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'"
        if ($rdp -and $rdp.SSLCertificateSHA1Hash) { $bindings += [pscustomobject]@{ Service = 'Remote Desktop'; Endpoint = 'RDP-Tcp'; Thumbprint = [string]$rdp.SSLCertificateSHA1Hash } }
    } catch { $bindings += [pscustomobject]@{ Service = 'Remote Desktop'; Endpoint = 'RDP-Tcp'; Thumbprint = "ERROR: $($_.Exception.Message)" } }

    try {
        foreach ($listener in Get-ChildItem -Path 'WSMan:\localhost\Listener') {
            $items = @(Get-ChildItem -Path $listener.PSPath)
            $transport = ($items | Where-Object Name -eq 'Transport').Value
            if ($transport -eq 'HTTPS') {
                $port = ($items | Where-Object Name -eq 'Port').Value
                $thumb = ($items | Where-Object Name -eq 'CertificateThumbprint').Value
                $bindings += [pscustomobject]@{ Service = 'WinRM HTTPS'; Endpoint = "port $port"; Thumbprint = [string]$thumb }
            }
        }
    } catch { $bindings += [pscustomobject]@{ Service = 'WinRM HTTPS'; Endpoint = ''; Thumbprint = "ERROR: $($_.Exception.Message)" } }

    $endpoint = $null
    foreach ($line in (& netsh.exe http show sslcert)) {
        if ($line -match ':\s+(\S+:\d+)\s*$' -and $line -notmatch '[0-9a-fA-F]{40}') { $endpoint = $Matches[1]; continue }
        if ($endpoint -and $line -match ':\s+([0-9a-fA-F]{40})\s*$') {
            $bindings += [pscustomobject]@{ Service = 'HTTP.sys'; Endpoint = $endpoint; Thumbprint = $Matches[1] }
            $endpoint = $null
        }
    }

    foreach ($b in $bindings) {
        $cert = $null
        if ($b.Thumbprint -and $b.Thumbprint -notlike 'ERROR:*') {
            foreach ($store in 'My', 'Remote Desktop', 'WebHosting') {
                $path = "Cert:\LocalMachine\$store\$($b.Thumbprint.ToUpper())"
                if (Test-Path -LiteralPath $path) { $cert = Get-Item -LiteralPath $path; $storeName = $store; break }
            }
        }
        [pscustomobject]@{
            Service    = $b.Service
            Endpoint   = $b.Endpoint
            Thumbprint = $b.Thumbprint
            Found      = [bool]$cert
            Store      = if ($cert) { $storeName } else { '' }
            Subject    = if ($cert) { $cert.Subject } else { '' }
            NotAfter   = if ($cert) { $cert.NotAfter } else { $null }
            HasKey     = if ($cert) { $cert.HasPrivateKey } else { $null }
            SelfSigned = if ($cert) { $cert.Subject -eq $cert.Issuer } else { $null }
        }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $rows = @(if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Service = 'Reachable'; Endpoint = ''; Subject = ''; Expires = $null; DaysLeft = $null; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    if ($rows.Count -eq 0) {
        [pscustomobject]@{ Computer = $computer; Service = 'Any'; Endpoint = ''; Subject = ''; Expires = $null; DaysLeft = $null; Status = 'OK'; Fix = 'No certificate bindings found.' }
    }
    foreach ($r in $rows) {
        $days = if ($r.NotAfter) { [math]::Floor(([datetime]$r.NotAfter - (Get-Date)).TotalDays) } else { $null }
        $status = 'OK'; $fix = ''
        if ($r.Thumbprint -like 'ERROR:*') { $status = 'UNKNOWN'; $fix = $r.Thumbprint }
        elseif (-not $r.Found) { $status = 'CRITICAL'; $fix = "Bound thumbprint $($r.Thumbprint) is not in the machine store. Re-bind the service to the current certificate." }
        elseif ($days -lt 0) { $status = 'CRITICAL'; $fix = 'Expired. Install the renewed certificate and re-bind the service to it.' }
        elseif (-not $r.HasKey) { $status = 'CRITICAL'; $fix = 'No private key: re-import the certificate with its key (PFX).' }
        elseif ($days -le $WarnDays) { $status = 'WARN'; $fix = "Expires in $days days. Renew it and re-bind (the binding does not follow a renewal automatically)." }
        elseif ($r.SelfSigned -and $r.Service -ne 'Remote Desktop') { $status = 'WARN'; $fix = 'Self-signed: clients will not trust it. Use a certificate from your CA.' }
        elseif ($r.SelfSigned) { $status = 'WARN'; $fix = 'Self-signed RDP certificate: fine for admin-only servers; use a CA certificate if users connect.' }
        [pscustomobject]@{ Computer = $computer; Service = $r.Service; Endpoint = $r.Endpoint; Subject = $r.Subject; Expires = $r.NotAfter; DaysLeft = $days; Status = $status; Fix = $fix }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Service certificate bindings' -PreContent "<h1>Service certificate bindings</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
