<#
.SYNOPSIS
    Reports the Windows Server version and Microsoft end-of-support date for one or more servers.

.DESCRIPTION
    Read-only. Queries the OS caption, version and build over CIM and compares it with a built-in
    table of Microsoft lifecycle end dates. Use it to find servers that are out of support or
    about to be (for example Windows Server 2016, extended support ends 12 January 2027).

    Run with no parameters to check the local machine. Use -ComputerName or -ListPath for
    remote servers (needs WinRM/CIM access and an account with read rights on the targets).

.PARAMETER ComputerName
    One or more server names. Default: the local computer.

.PARAMETER ListPath
    Text file with one server name per line. Blank lines and lines starting with # are ignored.

.PARAMETER OutputCsv
    Optional path for a CSV report.

.EXAMPLE
    .\Get-ServerEndOfSupport.ps1

.EXAMPLE
    .\Get-ServerEndOfSupport.ps1 -ListPath .\servers.txt -OutputCsv .\eos-report.csv

.NOTES
    Lifecycle dates are taken from Microsoft's lifecycle pages and may change.
    Always confirm against https://learn.microsoft.com/lifecycle/ before making decisions.
    Status: syntax-checked and linted; run it on a test server first.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName = @($env:COMPUTERNAME),
    [string]$ListPath,
    [string]$OutputCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Extended support end dates (UTC dates). Keep in sync with Microsoft Lifecycle.
$lifecycle = @(
    @{ Match = 'Windows Server 2008';          Name = 'Windows Server 2008 / 2008 R2'; End = [datetime]'2020-01-14' }
    @{ Match = 'Windows Server 2012 R2';       Name = 'Windows Server 2012 R2';        End = [datetime]'2023-10-10' }
    @{ Match = 'Windows Server 2012';          Name = 'Windows Server 2012';           End = [datetime]'2023-10-10' }
    @{ Match = 'Windows Server 2016';          Name = 'Windows Server 2016';           End = [datetime]'2027-01-12' }
    @{ Match = 'Windows Server 2019';          Name = 'Windows Server 2019';           End = [datetime]'2029-01-09' }
    @{ Match = 'Windows Server 2022';          Name = 'Windows Server 2022';           End = [datetime]'2031-10-14' }
    @{ Match = 'Windows Server 2025';          Name = 'Windows Server 2025';           End = [datetime]'2034-10-14' }
)

if ($ListPath) {
    $ComputerName = Get-Content -LiteralPath $ListPath |
        ForEach-Object { $_.Trim() } |
        Where-Object { $_ -and -not $_.StartsWith('#') }
}

$today = (Get-Date).Date
$results = foreach ($computer in $ComputerName) {
    try {
        $os = Get-CimInstance -ClassName Win32_OperatingSystem -ComputerName $computer -ErrorAction Stop
        $entry = $lifecycle | Where-Object { $os.Caption -like "*$($_.Match)*" } | Select-Object -First 1
        if ($entry) {
            $daysLeft = [int]($entry.End - $today).TotalDays
            $status = if ($daysLeft -lt 0) { 'OUT OF SUPPORT' }
                      elseif ($daysLeft -le 180) { 'ENDING SOON' }
                      else { 'SUPPORTED' }
            $endText = $entry.End.ToString('yyyy-MM-dd')
        }
        else {
            $daysLeft = $null
            $status = 'UNKNOWN VERSION'
            $endText = ''
        }
        [pscustomobject]@{
            Server        = $computer
            OperatingSystem = $os.Caption
            Build         = $os.BuildNumber
            SupportEnds   = $endText
            DaysLeft      = $daysLeft
            Status        = $status
        }
    }
    catch {
        [pscustomobject]@{
            Server        = $computer
            OperatingSystem = ''
            Build         = ''
            SupportEnds   = ''
            DaysLeft      = $null
            Status        = 'UNREACHABLE (unknown, not safe)'
        }
    }
}

$results | Sort-Object Status, Server | Format-Table -AutoSize

if ($OutputCsv) {
    $results | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Report written to $OutputCsv"
}
