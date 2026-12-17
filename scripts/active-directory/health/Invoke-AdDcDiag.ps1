<#
.SYNOPSIS
    Runs dcdiag against each domain controller and turns the text into one object per test.

.DESCRIPTION
    Read-only. dcdiag prints hundreds of lines; this wrapper keeps the part that matters: which
    test passed or failed on which DC, with a verdict and a first fix hint. The raw output of a
    failed test is kept in the Detail column so you can read the exact error.

    SystemLog, DFSREvent, FrsEvent and KccEvent failures are reported as WARN because they often
    fire on old or unrelated events; every other failed test is CRITICAL.

.PARAMETER ComputerName
    Domain controllers to test. Default: every DC in the domain.

.PARAMETER Test
    Only run these dcdiag tests, for example Replications, Advertising, DNS.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Invoke-AdDcDiag.ps1 | Where-Object Status -ne 'OK'

.EXAMPLE
    .\Invoke-AdDcDiag.ps1 -ComputerName dc01 -Test Replications, Advertising -HtmlReport .\dcdiag.html

.NOTES
    Minimum rights: Domain Users can run most tests; some (for example the event log tests) need
    local admin rights on the DC. Needs dcdiag.exe (RSAT AD DS tools or a DC).
    Status: parsed, linted and behaviour-tested with stubbed output; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidatePattern('^[A-Za-z]+$')]
    [string[]]$Test,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$hints = @{
    Connectivity       = 'Check DNS registration of the DC (A and CNAME records) and that RPC/LDAP ports are open.'
    Advertising        = 'Netlogon is not advertising the DC: check the NTDS and Netlogon services and SYSVOL readiness.'
    Replications       = 'Run Get-AdReplicationHealth.ps1 and Get-AdReplicationFailureExplainer.ps1 for the failing partners.'
    NetLogons          = 'Check the NETLOGON/SYSVOL shares and the "Access this computer from the network" right.'
    SysVolCheck        = 'SYSVOL is not ready: run Get-AdSysvolDfsrHealth.ps1.'
    DFSREvent          = 'Read the DFS Replication log on this DC; old warnings can be ignored once SYSVOL is healthy.'
    FrsEvent           = 'FRS events: plan the FRS to DFSR migration (Get-AdSysvolMigrationState.ps1).'
    KccEvent           = 'Read the Directory Service log for KCC errors (often a site with no reachable bridgehead).'
    KnowsOfRoleHolders = 'The DC cannot reach a FSMO holder: run Get-AdFsmoRoleHolders.ps1.'
    FsmoCheck          = 'A FSMO role holder is not reachable or not advertising: run Get-AdFsmoRoleHolders.ps1.'
    MachineAccount     = 'Check the DC computer account (UAC SERVER_TRUST_ACCOUNT, SPNs, location in Domain Controllers OU).'
    NCSecDesc          = 'Naming context permissions are missing for Enterprise Domain Controllers or Enterprise Read-only DCs.'
    ObjectsReplicated  = 'The DC or machine account has not replicated: check inbound replication.'
    RidManager         = 'The RID master is unreachable or the RID pool is low: run Get-AdFsmoRoleHolders.ps1.'
    Services           = 'A required service is stopped: run Get-AdDcServiceStatus.ps1.'
    SystemLog          = 'Errors in the System log during the last 60 minutes: read them; many are unrelated to AD.'
    VerifyReferences   = 'Server or NTDS Settings references are broken: often left by an unclean DC removal (metadata cleanup).'
    DNS                = 'Run Test-AdDnsHealth.ps1 for the failing records.'
    LocatorCheck       = 'A DC locator role (PDC, GC, KDC, time server) cannot be found: check SRV records.'
    Intersite          = 'Check site links and bridgeheads: run Test-AdSiteCoverage.ps1.'
    CheckSDRefDom      = 'A partition security descriptor reference domain is missing or wrong.'
    CrossRefValidation = 'A crossRef object is invalid: often left by a removed domain or application partition.'
}
$warnOnly = 'SystemLog', 'DFSREvent', 'FrsEvent', 'KccEvent'

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    $arguments = @("/s:$dc")
    foreach ($name in $Test) { $arguments += "/test:$name" }
    try {
        $lines = Invoke-AdExternalCommand -FilePath 'dcdiag.exe' -ArgumentList $arguments
    }
    catch {
        Write-AdFinding -Area 'Health' -Check 'dcdiag' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'Run from a machine with RSAT AD DS tools and network access to the DC.'
        continue
    }
    $buffer = [System.Collections.Generic.List[string]]::new()
    $found = 0
    foreach ($line in $lines) {
        if ($line -match '\.{3,}\s+(?<target>\S+)\s+(?<result>passed|failed)\s+test\s+(?<test>\S+)') {
            $found++
            $testName = $Matches['test']
            $passed = $Matches['result'] -eq 'passed'
            $status = if ($passed) { 'OK' } elseif ($warnOnly -contains $testName) { 'WARN' } else { 'CRITICAL' }
            $detail = if ($passed) { '' } else { (@($buffer | Where-Object { $_.Trim() } | Select-Object -Last 6) -join ' | ').Trim() }
            $fix = if ($passed) { '' } elseif ($hints.ContainsKey($testName)) { $hints[$testName] } else { "Run: dcdiag /s:$dc /test:$testName /v" }
            Write-AdFinding -Area 'Health' -Check "dcdiag $testName" -Target $Matches['target'] -Status $status -Detail $detail -Fix $fix
            $buffer.Clear()
        }
        elseif ($line -match 'Starting test:') { $buffer.Clear() }
        else { $buffer.Add($line) }
    }
    if ($found -eq 0) {
        Write-AdFinding -Area 'Health' -Check 'dcdiag' -Target $dc -Status 'UNKNOWN' -Detail ((@($lines) | Select-Object -Last 3) -join ' | ') -Fix 'dcdiag produced no test results; run it by hand to see why.'
    }
}

Export-AdReport -InputObject $results -Title 'dcdiag results' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
