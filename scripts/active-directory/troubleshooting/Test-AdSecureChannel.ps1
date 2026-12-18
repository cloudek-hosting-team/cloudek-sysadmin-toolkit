<#
.SYNOPSIS
    Tests the secure channel (trust relationship) between computers and the domain, without
    repairing anything.

.DESCRIPTION
    Read-only. For each computer:
      - local computer: Test-ComputerSecureChannel (no -Repair);
      - remote computer: "nltest /server:<computer> /sc_query:<domain>" (needs admin rights on it);
      - the computer account in AD: enabled, and machine password age (computers change it every
        30 days by default; much older usually means the computer is offline or its channel broke).
    Verdicts: CRITICAL when the channel test fails or the account is disabled, WARN when the machine
    password is older than -MaxPasswordAgeDays, UNKNOWN when the test cannot run.

.PARAMETER ComputerName
    Computers to test. Default: this computer.

.PARAMETER MaxPasswordAgeDays
    Machine password age that is WARN. Default 60.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdSecureChannel.ps1 -ComputerName srv01, srv02

.NOTES
    Minimum rights: Domain Users for the AD part; local admin on remote computers for nltest.
    Repair (not done here): on the computer, Test-ComputerSecureChannel -Repair -Credential <domain admin>
    or Reset-ComputerMachinePassword.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @([System.Environment]::MachineName),
    [ValidateRange(30, 3650)]
    [int]$MaxPasswordAgeDays = 60,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$domainName = (Get-ADDomain @splat).DNSRoot
$area = 'Troubleshooting'

$results = foreach ($computer in $ComputerName) {
    $short = ($computer -split '\.')[0]
    try {
        $account = Get-ADComputer -Identity $short -Properties Enabled, PasswordLastSet, DNSHostName @splat
        $age = Get-AdDaysSince (Get-AdValue $account 'PasswordLastSet')
        if (-not (Get-AdValue $account 'Enabled')) { Write-AdFinding -Area $area -Check 'Computer account' -Target $computer -Status 'CRITICAL' -Detail 'Disabled in AD.' -Fix 'Enable the account if the computer is still in use.' }
        Write-AdFinding -Area $area -Check 'Machine password age' -Target $computer -Status $(if ($null -eq $age) { 'UNKNOWN' } elseif ($age -gt $MaxPasswordAgeDays) { 'WARN' } else { 'OK' }) -Detail "$age days" -Fix $(if ($age -gt $MaxPasswordAgeDays) { 'The computer has not changed its password: it may be offline, restored from an old snapshot, or have a broken channel.' } else { '' })
    }
    catch { Write-AdFinding -Area $area -Check 'Computer account' -Target $computer -Status 'CRITICAL' -Detail $_.Exception.Message -Fix 'No computer account found: rejoin the computer to the domain.' }

    try {
        if ($short -eq [System.Environment]::MachineName) {
            $ok = Test-ComputerSecureChannel
            Write-AdFinding -Area $area -Check 'Secure channel' -Target $computer -Status $(if ($ok) { 'OK' } else { 'CRITICAL' }) -Detail "Test-ComputerSecureChannel: $ok" -Fix $(if (-not $ok) { 'Repair on this computer: Test-ComputerSecureChannel -Repair -Credential (Get-Credential).' } else { '' })
        }
        else {
            $output = @(Invoke-AdExternalCommand -FilePath 'nltest.exe' -ArgumentList "/server:$computer", "/sc_query:$domainName")
            $text = $output -join ' '
            $ok = $text -match 'Trusted DC Connection Status Status = 0 0x0' -and $text -match 'NERR_Success'
            $dc = ($output | Where-Object { $_ -match 'Trusted DC Name' } | Select-Object -First 1)
            Write-AdFinding -Area $area -Check 'Secure channel' -Target $computer -Status $(if ($ok) { 'OK' } else { 'CRITICAL' }) -Detail $(if ($ok) { "$dc".Trim() } else { ($output | Select-Object -Last 3) -join ' | ' }) -Fix $(if (-not $ok) { 'On the computer: Test-ComputerSecureChannel -Repair -Credential <domain account>, or rejoin it.' } else { '' })
        }
    }
    catch { Write-AdFinding -Area $area -Check 'Secure channel' -Target $computer -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'Secure channel test' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
