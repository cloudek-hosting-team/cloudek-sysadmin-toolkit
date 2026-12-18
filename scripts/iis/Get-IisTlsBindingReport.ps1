<#
.SYNOPSIS
    Reports every HTTPS binding in IIS with the certificate it uses, and flags expired, expiring, missing, weak and mismatched certificates.

.DESCRIPTION
    Read-only. For each HTTPS binding on each site the script follows the binding to its certificate
    (certificateHash and certificateStoreName on the binding) and reports subject, names, expiry, signature
    algorithm, key size and SNI flag.
      CRITICAL  certificate missing from the store, expired, or without a private key
      WARN      expires within -WarnDays; binding host name not covered by the certificate's names; SHA-1
                signature; RSA key smaller than 2048 bits; a non-SNI binding on port 443 that has a host name
                (only one certificate can be served per IP:port without SNI)
      OK        anything else
    Central Certificate Store bindings (sslFlags 2 or 3) are listed but not followed.
    For the same checks on non-IIS services (RDP, WinRM, other HTTP.sys bindings) use
    ..\windows-server\Test-ServiceCertificateBinding.ps1.

.PARAMETER ComputerName
    IIS servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER WarnDays
    Days before expiry that give WARN. Default 30.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-IisTlsBindingReport.ps1 -ComputerName WEB01, WEB02 -WarnDays 45 -HtmlReport .\iis-certs.html

.EXAMPLE
    .\Get-IisTlsBindingReport.ps1 | Where-Object Status -ne 'OK' | Format-List Site, Binding, Subject, Expires, Fix

.NOTES
    Rights: local administrator on the IIS server. Needs the WebAdministration module.
    sslFlags: 1 = SNI, 2 = Central Certificate Store, 3 = both (IIS 8 and later).
    Host name matching supports one leading wildcard label (*.contoso.com), as browsers do.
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
    Import-Module WebAdministration
    foreach ($site in Get-ChildItem IIS:\Sites) {
        foreach ($b in @($site.Bindings.Collection | Where-Object { $_.protocol -eq 'https' })) {
            $info = [string]$b.bindingInformation
            $parts = $info -split ':'
            $hostName = if ($parts.Count -ge 3) { $parts[-1] } else { '' }
            $port = if ($parts.Count -ge 2) { $parts[-2] } else { '' }
            $flags = [int]$b.sslFlags
            $hash = [string]$b.certificateHash
            $store = if ($b.certificateStoreName) { [string]$b.certificateStoreName } else { 'My' }
            $cert = $null
            if ($hash -and ($flags -band 2) -eq 0) {
                $path = "Cert:\LocalMachine\$store\$hash"
                if (Test-Path -LiteralPath $path) { $cert = Get-Item -LiteralPath $path }
            }
            $names = @()
            if ($cert) {
                $names = @($cert.DnsNameList | ForEach-Object { [string]$_.Unicode })
                if (-not $names.Count -and $cert.Subject -match 'CN=([^,]+)') { $names = @($Matches[1]) }
            }
            [pscustomobject]@{
                Site      = $site.Name
                Binding   = $info
                HostName  = $hostName
                Port      = $port
                SslFlags  = $flags
                Hash      = $hash
                Store     = $store
                Found     = [bool]$cert
                Subject   = if ($cert) { $cert.Subject } else { '' }
                Names     = $names
                NotAfter  = if ($cert) { $cert.NotAfter } else { $null }
                HasKey    = if ($cert) { $cert.HasPrivateKey } else { $null }
                Signature = if ($cert) { [string]$cert.SignatureAlgorithm.FriendlyName } else { '' }
                KeyAlg    = if ($cert) { [string]$cert.PublicKey.Oid.FriendlyName } else { '' }
                KeySize   = if ($cert -and $cert.PublicKey.Key -and $cert.PublicKey.Key.PSObject.Properties['KeySize']) { [int]$cert.PublicKey.Key.KeySize } else { $null }
            }
        }
    }
}

function Test-NameMatch {
    param([string]$HostName, [string[]]$Names)
    foreach ($n in $Names) {
        if ($n -eq $HostName) { return $true }
        if ($n.StartsWith('*.') -and $HostName -like "*.$($n.Substring(2))" -and ($HostName.Split('.').Count -eq $n.Split('.').Count)) { return $true }
    }
    $false
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $rows = @(if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Site = ''; Binding = 'Reachable'; Subject = ''; Expires = $null; DaysLeft = $null; Details = ''; Status = 'UNKNOWN'; Fix = "$($_.Exception.Message) Needs IIS with the WebAdministration module." }
        continue
    }
    if (-not $rows.Count) {
        [pscustomobject]@{ Computer = $computer; Site = ''; Binding = 'none'; Subject = ''; Expires = $null; DaysLeft = $null; Details = ''; Status = 'OK'; Fix = 'No HTTPS bindings found.' }
    }
    foreach ($r in $rows) {
        $days = if ($r.NotAfter) { [math]::Floor(([datetime]$r.NotAfter - (Get-Date)).TotalDays) } else { $null }
        $status = 'OK'; $fix = @()
        if (($r.SslFlags -band 2) -ne 0) {
            $fix += 'Central Certificate Store binding: the certificate is chosen from the CCS share by host name; check that share.'
        } elseif (-not $r.Found) {
            $status = 'CRITICAL'; $fix += "Certificate $($r.Hash) is not in LocalMachine\$($r.Store). Edit the binding and pick the current certificate."
        } else {
            if ($days -lt 0) { $status = 'CRITICAL'; $fix += 'Expired. Install the renewed certificate and update this binding.' }
            elseif ($days -le $WarnDays) { $status = 'WARN'; $fix += "Expires in $days days. Renew and update the binding (it does not follow a renewal unless your ACME client or CCS handles it)." }
            if (-not $r.HasKey) { $status = 'CRITICAL'; $fix += 'No private key: re-import the PFX.' }
            if ($r.HostName -and -not (Test-NameMatch -HostName $r.HostName -Names @($r.Names))) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += "Host name $($r.HostName) is not in the certificate names ($(@($r.Names) -join ', ')): browsers will warn." }
            if ($r.Signature -match '(?i)sha1') { if ($status -eq 'OK') { $status = 'WARN' }; $fix += 'SHA-1 signature: replace with a SHA-256 certificate.' }
            if ($r.KeyAlg -eq 'RSA' -and $r.KeySize -and $r.KeySize -lt 2048) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += "RSA key of $($r.KeySize) bits: reissue with 2048 bits or more." }
        }
        if ($r.HostName -and $r.Port -eq '443' -and ($r.SslFlags -band 1) -eq 0) { if ($status -eq 'OK') { $status = 'WARN' }; $fix += 'Host name binding without SNI: every non-SNI site on this IP:port shares one certificate. Tick "Require Server Name Indication".' }
        [pscustomobject]@{
            Computer = $computer; Site = $r.Site; Binding = $r.Binding; Subject = $r.Subject; Expires = $r.NotAfter; DaysLeft = $days
            Details  = "SNI=$((($r.SslFlags -band 1) -ne 0)); store $($r.Store); $($r.Signature); $($r.KeyAlg) $($r.KeySize)"
            Status   = $status; Fix = $fix -join ' '
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'IIS TLS bindings' -PreContent "<h1>IIS HTTPS bindings and certificates</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
