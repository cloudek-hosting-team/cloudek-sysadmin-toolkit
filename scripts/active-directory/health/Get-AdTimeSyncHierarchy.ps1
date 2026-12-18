<#
.SYNOPSIS
    Shows where every domain controller gets its time from and how far its clock is off.

.DESCRIPTION
    Read-only. Kerberos rejects tickets when clocks differ by more than 5 minutes (the default
    "Maximum tolerance for computer clock synchronization"), so time is a common hidden cause of
    logon failures. For each DC this script runs:
      w32tm /query /computer:<dc> /source
      w32tm /stripchart /computer:<dc> /samples:1 /dataonly
    and reports:
      - CRITICAL when a DC uses "Local CMOS Clock" or "Free-running System Clock", or its offset
        from this computer is more than 5 minutes;
      - WARN when the forest-root PDC emulator takes time from another DC instead of a reliable
        external source, or the offset is more than -WarnSeconds.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER WarnSeconds
    Offset reported as WARN. Default 2.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdTimeSyncHierarchy.ps1

.NOTES
    Minimum rights: Domain Users for /stripchart; /query /computer may need local admin on the DC.
    Run it from a machine whose own clock is correct: offsets are measured from here.
    Status: parsed, linted and behaviour-tested with stubbed output; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 300)]
    [int]$WarnSeconds = 2,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$domain = Get-ADDomain @splat
$forest = Get-ADForest @splat
$isRootDomain = $domain.DNSRoot -eq $forest.RootDomain
$dcNames = @(Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)
$hostNames = @($dcNames | ForEach-Object { $_.ToLowerInvariant() })

$results = foreach ($dc in $dcNames) {
    $isRootPdc = $isRootDomain -and ($dc -eq $domain.PDCEmulator)
    $source = ''
    $offset = $null
    $problems = @()
    $status = 'OK'
    try {
        $source = (@(Invoke-AdExternalCommand -FilePath 'w32tm.exe' -ArgumentList '/query', "/computer:$dc", '/source') | Where-Object { $_.Trim() } | Select-Object -First 1)
        $source = "$source".Trim()
    }
    catch { $problems += "source unknown: $($_.Exception.Message)" }
    try {
        $chart = @(Invoke-AdExternalCommand -FilePath 'w32tm.exe' -ArgumentList '/stripchart', "/computer:$dc", '/samples:1', '/dataonly')
        $sample = $chart | Where-Object { $_ -match ',\s*(?<o>[+-]\d+(\.\d+)?)s' } | Select-Object -Last 1
        if ($sample -and $sample -match ',\s*(?<o>[+-]\d+(\.\d+)?)s') { $offset = [double]$Matches['o'] }
        else { $problems += 'offset unknown' }
    }
    catch { $problems += "offset unknown: $($_.Exception.Message)" }

    $fix = ''
    if ($source -match 'Local CMOS Clock|Free-running System Clock') {
        $status = 'CRITICAL'
        $fix = if ($isRootPdc) { 'Configure the forest-root PDC emulator to sync from reliable NTP servers (w32tm /config /manualpeerlist:... /syncfromflags:manual /reliable:yes /update).' } else { 'Set the DC back to domain hierarchy: w32tm /config /syncfromflags:domhier /update, then restart W32Time.' }
    }
    elseif ($isRootPdc -and $source -and ($hostNames -contains ($source -replace ',0x\d+$', '').ToLowerInvariant())) {
        $status = 'WARN'
        $fix = 'The forest-root PDC emulator syncs from another DC; point it to an external reliable NTP source.'
    }
    if ($null -ne $offset) {
        if ([math]::Abs($offset) -gt 300) { $status = 'CRITICAL'; $fix = 'Clock is more than 5 minutes off: Kerberos will fail. Fix the time source, then w32tm /resync.' }
        elseif ([math]::Abs($offset) -gt $WarnSeconds -and $status -eq 'OK') { $status = 'WARN'; $fix = 'Offset is larger than expected; check the time source and virtualization host time sync.' }
    }
    if ($problems.Count -gt 0 -and $status -eq 'OK') { $status = 'UNKNOWN' }

    [pscustomobject]@{
        DomainController = $dc
        Role             = if ($isRootPdc) { 'Forest-root PDC emulator' } elseif ($dc -eq $domain.PDCEmulator) { 'PDC emulator' } else { 'DC' }
        TimeSource       = $source
        OffsetSeconds    = $offset
        Status           = $status
        Detail           = $problems -join '; '
        Fix              = $fix
    }
}

Export-AdReport -InputObject $results -Title 'Time sync hierarchy' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
