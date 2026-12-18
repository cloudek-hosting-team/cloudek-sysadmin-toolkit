<#
.SYNOPSIS
    Shows which account every Windows service runs as, and flags named accounts, unquoted paths and missing binaries.

.DESCRIPTION
    Read-only. Reads Win32_Service on each server and reports the "runs as" account (StartName) and binary.
      CRITICAL  unquoted service path that contains a space before the .exe (a classic privilege escalation
                when a folder on the path is writable), or a service running as a Domain Admin-style account
                you name in -PrivilegedAccount
      WARN      service runs as a named user account (password must be managed by hand; consider a gMSA),
                or the service binary is missing
      OK        built-in accounts (LocalSystem, LocalService, NetworkService), virtual accounts (NT SERVICE\x)
                and gMSAs (names ending in $)
    Use the list to find every server a service account is used on before you change its password.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER PrivilegedAccount
    Account names (wildcards allowed) that must never run a service, for example 'CONTOSO\Administrator', '*admin*'.

.PARAMETER Account
    Only show services that run as accounts matching this pattern, for example '*svc-sql*'.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-ServiceAccountAudit.ps1 -ComputerName (Get-Content .\servers.txt) -Account '*svc-backup*'

    Finds every server and service that uses the svc-backup account.

.EXAMPLE
    .\Get-ServiceAccountAudit.ps1 -PrivilegedAccount '*\Administrator', '*da-*' | Where-Object Status -ne 'OK'

.NOTES
    Rights: any user can read the service list; local administrator is needed to test whether binaries exist
    in protected folders. Uses Get-CimInstance Win32_Service.
    Tested: parsed and linted on macOS and tested with stubbed cmdlets. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string[]]$PrivilegedAccount,
    [string]$Account,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    Get-CimInstance -ClassName Win32_Service | ForEach-Object {
        $path = [string]$_.PathName
        $exe = ''
        if ($path -match '^\s*"([^"]+)"') { $exe = $Matches[1] }
        elseif ($path -match '^\s*(.+?\.exe)') { $exe = $Matches[1] }
        $exe = [Environment]::ExpandEnvironmentVariables($exe)
        [pscustomobject]@{
            Name      = $_.Name
            Display   = $_.DisplayName
            StartName = [string]$_.StartName
            StartMode = [string]$_.StartMode
            State     = [string]$_.State
            PathName  = $path
            Exe       = $exe
            ExeExists = if ($exe -and [IO.Path]::IsPathRooted($exe)) { Test-Path -LiteralPath $exe } else { $null }
        }
    }
}

$builtIn = '^(?i)(localsystem|nt authority\\(localservice|local service|networkservice|network service|system)|nt service\\.+|nt virtual machine\\.+)$'

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $services = @(if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Service = 'Reachable'; RunsAs = ''; StartMode = ''; State = ''; Path = ''; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    foreach ($svc in $services) {
        if ($Account -and $svc.StartName -notlike $Account) { continue }
        $status = 'OK'; $fix = @()
        $unquoted = $svc.PathName -and $svc.PathName -notmatch '^\s*"' -and $svc.Exe -match ' ' -and $svc.Exe -notmatch '^(?i)[a-z]:\\windows\\'
        if ($unquoted) { $status = 'CRITICAL'; $fix += 'Unquoted path with spaces: put the executable path in quotes in the ImagePath registry value.' }
        foreach ($pattern in @($PrivilegedAccount)) {
            if ($pattern -and $svc.StartName -like $pattern) { $status = 'CRITICAL'; $fix += "Runs as a privileged account ($pattern): use a dedicated least-privilege account or gMSA." }
        }
        $isGmsa = $svc.StartName -match '\$$'
        if ($svc.StartName -and $svc.StartName -notmatch $builtIn -and -not $isGmsa) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += 'Named user account: record the owner and password rotation, or move it to a gMSA.'
        }
        if ($svc.ExeExists -eq $false) {
            if ($status -eq 'OK') { $status = 'WARN' }
            $fix += 'Binary not found: the product may have been removed; disable or delete the service after checking.'
        }
        [pscustomobject]@{
            Computer  = $computer
            Service   = "$($svc.Name) ($($svc.Display))"
            RunsAs    = $svc.StartName
            StartMode = $svc.StartMode
            State     = $svc.State
            Path      = $svc.PathName
            Status    = $status
            Fix       = $fix -join ' '
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Service account audit' -PreContent "<h1>Service account audit</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
