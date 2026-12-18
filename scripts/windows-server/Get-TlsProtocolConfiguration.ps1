<#
.SYNOPSIS
    Reports which SSL/TLS protocol versions and cipher suites Windows (SCHANNEL) and .NET will use on a server.

.DESCRIPTION
    Read-only. Reads the SCHANNEL protocol keys for the server side
    (HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\<protocol>\Server, value Enabled),
    the .NET Framework strong-crypto settings and the enabled cipher suites:
      CRITICAL  SSL 2.0 or SSL 3.0 enabled, or TLS 1.2 explicitly disabled
      WARN      TLS 1.0 or TLS 1.1 enabled or left at the OS default (older Windows Server versions keep them on);
                the .NET values SchUseStrongCrypto / SystemDefaultTlsVersions not set to 1;
                cipher suites with RC4, 3DES, DES, NULL, EXPORT or MD5
      OK        anything else
    "Not set" means Windows uses its built-in default for that OS version.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER SkipCipherSuites
    Do not list cipher suites.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-TlsProtocolConfiguration.ps1 | Where-Object Status -ne 'OK'

.EXAMPLE
    .\Get-TlsProtocolConfiguration.ps1 -ComputerName WEB01, WEB02 -HtmlReport .\tls.html

.NOTES
    Rights: any user can read these keys; local administrator is simplest for remote use.
    The SCHANNEL key layout and the Enabled value (1 on, 0 off) were checked against Microsoft Learn
    "TLS registry settings". The DisabledByDefault value and the .NET values SchUseStrongCrypto and
    SystemDefaultTlsVersions (HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319 and the WOW6432Node copy) are
    from Microsoft's TLS best-practices guidance but were not re-verified for this release (unverified).
    Get-TlsCipherSuite (TLS module) exists on Windows Server 2016 and later; on older versions the cipher row is UNKNOWN.
    Changing these settings needs a restart and can break old clients: test first. This script changes nothing.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [switch]$SkipCipherSuites,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([bool]$SkipCipherSuites)
    $base = 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols'
    $protocols = foreach ($name in 'SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1', 'TLS 1.2', 'TLS 1.3') {
        $key = Join-Path $base "$name\Server"
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        [pscustomobject]@{
            Protocol          = $name
            Enabled           = if ($props -and $props.PSObject.Properties['Enabled']) { [int64]$props.Enabled } else { $null }
            DisabledByDefault = if ($props -and $props.PSObject.Properties['DisabledByDefault']) { [int64]$props.DisabledByDefault } else { $null }
        }
    }
    $dotnet = foreach ($key in 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319') {
        $props = Get-ItemProperty -LiteralPath $key -ErrorAction SilentlyContinue
        foreach ($value in 'SchUseStrongCrypto', 'SystemDefaultTlsVersions') {
            [pscustomobject]@{ Key = $key; Value = $value; Data = if ($props -and $props.PSObject.Properties[$value]) { [int64]$props.$value } else { $null } }
        }
    }
    $ciphers = $null; $cipherError = ''
    if (-not $SkipCipherSuites) {
        try { $ciphers = @(Get-TlsCipherSuite | ForEach-Object { $_.Name }) } catch { $cipherError = $_.Exception.Message }
    }
    $build = [int](Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').CurrentBuild
    [pscustomobject]@{ Protocols = @($protocols); DotNet = @($dotnet); Ciphers = $ciphers; CipherError = $cipherError; Build = $build }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $data = if ($isLocal) { & $probe ([bool]$SkipCipherSuites) } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList ([bool]$SkipCipherSuites) -ErrorAction Stop }
    } catch {
        [pscustomobject]@{ Computer = $computer; Area = 'Reachable'; Setting = ''; Value = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Check WinRM (Test-WSMan) and permissions.' }
        continue
    }
    foreach ($p in $data.Protocols) {
        $explicitOn = $null -ne $p.Enabled -and $p.Enabled -ne 0
        $explicitOff = $p.Enabled -eq 0
        $valueText = if ($null -eq $p.Enabled) { 'not set (OS default)' } else { "Enabled=$($p.Enabled); DisabledByDefault=$($p.DisabledByDefault)" }
        $status = 'OK'; $fix = ''
        switch ($p.Protocol) {
            { $_ -in 'SSL 2.0', 'SSL 3.0' } {
                if ($explicitOn) { $status = 'CRITICAL'; $fix = "Disable $($p.Protocol): set Server\Enabled = 0 and restart." }
            }
            { $_ -in 'TLS 1.0', 'TLS 1.1' } {
                if (-not $explicitOff) { $status = 'WARN'; $fix = "Plan to disable $($p.Protocol) (Server\Enabled = 0) after checking no client still needs it (Schannel event logging helps)." }
            }
            'TLS 1.2' {
                if ($explicitOff) { $status = 'CRITICAL'; $fix = 'TLS 1.2 is disabled: most modern clients will fail. Set Server\Enabled = 1.' }
            }
            'TLS 1.3' {
                if ($data.Build -lt 20348) { $valueText = "$valueText; TLS 1.3 needs Windows Server 2022 or later" }
            }
        }
        [pscustomobject]@{ Computer = $computer; Area = 'SCHANNEL server protocol'; Setting = $p.Protocol; Value = $valueText; Status = $status; Fix = $fix }
    }
    foreach ($d in $data.DotNet) {
        $ok = $d.Data -eq 1
        [pscustomobject]@{ Computer = $computer; Area = '.NET Framework'; Setting = "$($d.Value) ($(if ($d.Key -like '*WOW6432Node*') { '32-bit' } else { '64-bit' }))"
            Value = if ($null -eq $d.Data) { 'not set' } else { $d.Data }; Status = if ($ok) { 'OK' } else { 'WARN' }
            Fix = if ($ok) { '' } else { "Set $($d.Value) = 1 (DWORD) under $($d.Key) so .NET 4.x apps use the OS TLS defaults (TLS 1.2+)." } }
    }
    if (-not $SkipCipherSuites) {
        if ($data.CipherError) {
            [pscustomobject]@{ Computer = $computer; Area = 'Cipher suites'; Setting = 'Get-TlsCipherSuite'; Value = $data.CipherError; Status = 'UNKNOWN'; Fix = 'Needs Windows Server 2016 or later; on older versions check HKLM:\SYSTEM\CurrentControlSet\Control\Cryptography\Configuration\Local\Default\00010002.' }
        } else {
            $weak = @($data.Ciphers | Where-Object { $_ -match '(?i)RC4|3DES|_DES_|NULL|EXPORT|_MD5' })
            [pscustomobject]@{ Computer = $computer; Area = 'Cipher suites'; Setting = 'Weak suites enabled'; Value = if ($weak.Count) { $weak -join ', ' } else { "none of $(@($data.Ciphers).Count) enabled suites" }
                Status = if ($weak.Count) { 'WARN' } else { 'OK' }
                Fix = if ($weak.Count) { 'Remove these with Group Policy (SSL Cipher Suite Order) or Disable-TlsCipherSuite after testing clients.' } else { '' } }
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'TLS configuration' -PreContent "<h1>TLS protocol and cipher configuration</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
