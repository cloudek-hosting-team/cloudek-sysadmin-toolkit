<#
.SYNOPSIS
    Lists current replication failures and explains each error code in plain language with the
    first things to check.

.DESCRIPTION
    Read-only. Uses Get-ADReplicationFailure for every DC in the domain or forest and maps the
    Win32 error to a cause and a next step, with a Microsoft Learn link where Microsoft has a
    dedicated article. Status: CRITICAL for failures older than 24 hours or error 8614, WARN for
    newer ones.

.PARAMETER Scope
    Domain (default) or Forest.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdReplicationFailureExplainer.ps1 -Scope Forest

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Fix the oldest failure first: 8614 can hide an earlier 1722, 8524 or 8453.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateSet('Domain', 'Forest')]
    [string]$Scope = 'Domain',
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$learn = 'https://learn.microsoft.com/troubleshoot/windows-server/active-directory/'
$explain = @{
    5            = @('Access is denied.', 'Check time skew, the secure channel and computer account password of both DCs, and that RestrictRemoteClients is not set.', "${learn}replications-fail-with-error-5")
    1256         = @('The remote system is not available.', 'Check the partner DC is up, and DNS and network paths between the DCs.', '')
    1396         = @('Logon failure: the target account name is incorrect.', 'Kerberos found the wrong account for the partner: check for duplicate SPNs, stale DNS records and the partner computer account.', '')
    1722         = @('The RPC server is unavailable.', 'Check DNS resolution of the partner, TCP 135 and the dynamic RPC range (49152-65535) between the DCs, and that the partner is running.', "${learn}replication-error-1722-rpc-server-unavailable")
    1753         = @('There are no more endpoints available from the endpoint mapper.', 'The NTDS RPC endpoint is not registered on the partner: check NTDS is running there and firewalls do not block the dynamic RPC range.', '')
    1818         = @('The remote procedure call was cancelled.', 'Usually a slow or congested link timing out: check the WAN path and partner load.', '')
    1908         = @('Could not find the domain controller for this domain.', 'Check DC locator SRV records and DNS client settings (health/Test-AdDnsHealth.ps1).', '')
    8418         = @('The replication operation failed because of a schema mismatch.', 'Schema changes have not replicated yet; check schema master replication first.', "${learn}replication-error-8418")
    8451         = @('The replication operation encountered a database error.', 'Check the NTDS database on the destination (Directory Service log, disk); integrity checks need DSRM.', '')
    8453         = @('Replication access was denied.', 'Check the destination DC has replication rights on the partition (dcdiag /test:NCSecDesc) and its computer account flags (dcdiag /test:MachineAccount).', "${learn}replication-error-8453")
    8456         = @('The source server is currently rejecting replication requests.', 'Outbound replication is disabled on the source (repadmin /options <dc> shows DISABLE_OUTBOUND_REPL), often after USN rollback or tombstone protection.', '')
    8457         = @('The destination server is currently rejecting replication requests.', 'Inbound replication is disabled on the destination (repadmin /options <dc>). Find out why before re-enabling.', '')
    8464         = @('Synchronization attempt failed because the destination DC is waiting for new partial attributes.', 'A Global Catalog is rebuilding its partial attribute set: usually clears on its own.', '')
    8524         = @('The DSA operation is unable to proceed because of a DNS lookup failure.', 'The partner''s _msdcs CNAME or host record cannot be resolved: check DNS client settings on both DCs and stale NTDS Settings objects.', "${learn}replication-error-8524")
    8589         = @('The DS cannot derive a service principal name for the target server.', 'The server object of the partner lacks a serverReference: often left by an unclean DC removal (metadata cleanup).', '')
    8606         = @('Insufficient attributes were given to create an object.', 'Lingering objects: run health/Find-AdLingeringObjects.ps1 and clean them up before forcing replication.', '')
    8614         = @('The directory service cannot replicate with this server because the time since the last replication exceeded the tombstone lifetime.', 'Do not force replication or disable strict mode. Check for lingering objects; usually the stale DC is demoted and rebuilt.', "${learn}replication-error-8614")
    -2146893022  = @('The target principal name is incorrect (0x80090322).', 'Kerberos ticket for the partner was encrypted with an old password: check the partner computer account password, duplicate SPNs and DNS pointing to the wrong host.', '')
}

$splat = Get-AdServerSplat -Server $Server
$target = if ($Scope -eq 'Forest') { (Get-ADForest @splat).Name } else { (Get-ADDomain @splat).DNSRoot }
$failures = @(Get-ADReplicationFailure -Target $target -Scope $Scope @splat | Where-Object { [int](Get-AdValue $_ 'FailureCount') -gt 0 -or [int](Get-AdValue $_ 'LastError') -ne 0 })

$results = foreach ($failure in $failures) {
    $code = [int](Get-AdValue $failure 'LastError')
    $info = if ($explain.ContainsKey($code)) { $explain[$code] } else { @("Error $code.", "Run: net helpmsg $code, then repadmin /showrepl $($failure.Server).", '') }
    $first = Get-AdValue $failure 'FirstFailureTime'
    $age = if ($first) { ((Get-Date) - [datetime]$first).TotalHours } else { 0 }
    $partner = "$(Get-AdValue $failure 'Partner')"
    if ($partner -match '^CN=NTDS Settings,CN=(?<n>[^,]+),') { $partner = $Matches['n'] }
    [pscustomobject]@{
        Destination  = $failure.Server
        Partner      = $partner
        Error        = $code
        Meaning      = $info[0]
        FailureCount = Get-AdValue $failure 'FailureCount'
        FirstFailure = $first
        Status       = $(if ($code -eq 8614 -or $age -gt 24) { 'CRITICAL' } else { 'WARN' })
        Fix          = $info[1]
        LearnMore    = $info[2]
    }
}
if ($failures.Count -eq 0) { $results = @(Write-AdFinding -Area 'Troubleshooting' -Check 'Replication failures' -Target $target -Status 'OK' -Detail 'No current replication failures.') }

Export-AdReport -InputObject $results -Title 'Replication failures explained' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
