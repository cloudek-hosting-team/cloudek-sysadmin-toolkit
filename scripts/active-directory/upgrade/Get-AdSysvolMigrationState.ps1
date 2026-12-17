<#
.SYNOPSIS
    Shows whether SYSVOL still replicates with FRS or has fully moved to DFSR (FRS to DFSR
    migration state).

.DESCRIPTION
    Read-only. FRS is deprecated: Windows Server 2019 and later cannot be promoted as a DC in a
    domain whose SYSVOL still uses FRS. The script reads:
      - msDFSR-Flags on CN=DFSR-GlobalSettings,CN=System (0 Start, 16 Prepared, 32 Redirected,
        48 Eliminated, per Microsoft's "Verifying the state of SYSVOL migration");
      - whether the DFSR "Domain System Volume" replication group exists;
      - whether FRS SYSVOL member objects still exist under CN=File Replication Service;
      - optionally "dfsrmig /getglobalstate" (run it where the PDC emulator is reachable);
      - whether the NTFRS service is still running on any DC.
    Verdicts: OK when DFSR is used and FRS is gone (Eliminated); WARN during migration
    (Prepared / Redirected) or when NTFRS still runs; CRITICAL when SYSVOL still uses FRS.

.PARAMETER UseDfsrmig
    Also run "dfsrmig /getglobalstate".

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdSysvolMigrationState.ps1 -UseDfsrmig

.NOTES
    Minimum rights: Domain Users (read); the NTFRS service check needs CIM access to the DCs.
    Migration to Eliminated is irreversible; follow Microsoft's SYSVOL migration guide.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$UseDfsrmig,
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
$dn = $domain.DistinguishedName
$area = 'Upgrade'
$stateNames = @{ 0 = 'Start'; 16 = 'Prepared'; 32 = 'Redirected'; 48 = 'Eliminated' }
$results = [System.Collections.Generic.List[object]]::new()

$flags = $null
try { $flags = Get-AdValue (Get-ADObject -Identity "CN=DFSR-GlobalSettings,CN=System,$dn" -Properties 'msDFSR-Flags' @splat) 'msDFSR-Flags' } catch { Write-Verbose 'DFSR-GlobalSettings not found.' }
$dfsrGroup = @(Get-ADObject -SearchBase "CN=System,$dn" -LDAPFilter '(&(objectClass=msDFSR-ReplicationGroup)(cn=Domain System Volume))' @splat).Count -gt 0
$frsMembers = @()
try { $frsMembers = @(Get-ADObject -SearchBase "CN=File Replication Service,CN=System,$dn" -LDAPFilter '(objectClass=nTFRSMember)' @splat) } catch { Write-Verbose 'No FRS container.' }

$stateText = if ($null -eq $flags) { 'not set' } elseif ($stateNames.ContainsKey([int]$flags)) { "$flags ($($stateNames[[int]$flags]))" } else { "$flags" }
$usesFrs = $frsMembers.Count -gt 0 -and ($null -eq $flags -or [int]$flags -lt 32)
$status = if ($usesFrs) { 'CRITICAL' } elseif ($null -ne $flags -and [int]$flags -in 16, 32) { 'WARN' } elseif ($dfsrGroup) { 'OK' } else { 'UNKNOWN' }
$fix = switch ($status) {
    'CRITICAL' { 'SYSVOL still uses FRS: migrate with dfsrmig /setglobalstate 1, 2, 3 (Prepared, Redirected, Eliminated), checking /getmigrationstate between steps, before adding Windows Server 2019+ DCs.' }
    'WARN' { 'Migration started but not finished: complete it to Eliminated.' }
    'UNKNOWN' { 'Neither FRS nor DFSR SYSVOL objects found: check permissions or run dfsrmig /getglobalstate.' }
    default { '' }
}
$results.Add((Write-AdFinding -Area $area -Check 'SYSVOL replication engine' -Target $domain.DNSRoot -Status $status -Detail ("msDFSR-Flags {0}; DFSR SYSVOL group {1}; FRS SYSVOL members {2}" -f $stateText, $dfsrGroup, $frsMembers.Count) -Fix $fix))

if ($UseDfsrmig) {
    try {
        $output = @(Invoke-AdExternalCommand -FilePath 'dfsrmig.exe' -ArgumentList '/getglobalstate')
        $line = $output | Where-Object { $_ -match "global state:\s*'(?<s>[^']+)'" } | Select-Object -First 1
        $global = if ($line -and $line -match "global state:\s*'(?<s>[^']+)'") { $Matches['s'] } else { ($output -join ' ').Trim() }
        $results.Add((Write-AdFinding -Area $area -Check 'dfsrmig global state' -Target $domain.PDCEmulator -Status $(if ($global -eq 'Eliminated') { 'OK' } elseif ($global -in 'Prepared', 'Redirected') { 'WARN' } elseif ($global -eq 'Start') { 'CRITICAL' } else { 'UNKNOWN' }) -Detail $global))
    }
    catch { $results.Add((Write-AdFinding -Area $area -Check 'dfsrmig global state' -Target $domain.PDCEmulator -Status 'UNKNOWN' -Detail $_.Exception.Message)) }
}

foreach ($dc in (Get-AdDomainControllerName -Server $Server)) {
    try {
        $ntfrs = Get-AdServiceState -ComputerName $dc -Name 'NtFrs' | Select-Object -First 1
        if ($ntfrs -and $ntfrs.State -eq 'Running') {
            $results.Add((Write-AdFinding -Area $area -Check 'NTFRS service' -Target $dc -Status $(if ($usesFrs) { 'INFO' } else { 'WARN' }) -Detail 'Running' -Fix $(if (-not $usesFrs) { 'After Eliminated, FRS should be stopped; check it is not replicating other content sets.' } else { '' })))
        }
    }
    catch { Write-Verbose "NTFRS state unknown on $dc" }
}

Export-AdReport -InputObject $results -Title 'SYSVOL migration state' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
