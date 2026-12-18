<#
.SYNOPSIS
    Shows every inbound replication link in the forest with its last success, failures and latency.

.DESCRIPTION
    Read-only. Uses Get-ADReplicationPartnerMetadata for every DC and partition, the object
    equivalent of "repadmin /showrepl * /csv". For each link it reports how long ago the last
    successful replication was (the practical replication latency), the last result code and the
    number of consecutive failures.

    Verdicts: CRITICAL when the last success is older than -CriticalHours or the link has never
    replicated; WARN when it is older than -WarnHours or the last attempt failed; OK otherwise.

.PARAMETER Scope
    Domain (default) or Forest.

.PARAMETER WarnHours
    Age of the last success that is reported as WARN. Default 6 (covers the default 3-hour
    inter-site schedule with margin).

.PARAMETER CriticalHours
    Age of the last success that is reported as CRITICAL. Default 24.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdReplicationHealth.ps1 -Scope Forest | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Error codes are explained by Get-AdReplicationFailureExplainer.ps1.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateSet('Domain', 'Forest')]
    [string]$Scope = 'Domain',
    [ValidateRange(1, 720)]
    [int]$WarnHours = 6,
    [ValidateRange(1, 4320)]
    [int]$CriticalHours = 24,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$target = if ($Scope -eq 'Forest') { (Get-ADForest @splat).Name } else { (Get-ADDomain @splat).DNSRoot }

$links = @(Get-ADReplicationPartnerMetadata -Target $target -Scope $Scope -Partition * -PartnerType Inbound @splat)

$results = foreach ($link in $links) {
    $partner = "$(Get-AdValue $link 'Partner')"
    $partnerName = if ($partner -match '^CN=NTDS Settings,CN=(?<name>[^,]+),') { $Matches['name'] } else { $partner }
    $lastSuccess = Get-AdValue $link 'LastReplicationSuccess'
    $result = [int](Get-AdValue $link 'LastReplicationResult')
    $failures = [int](Get-AdValue $link 'ConsecutiveReplicationFailures')
    $hours = if ($lastSuccess -and ([datetime]$lastSuccess).Year -gt 1601) { [math]::Round(((Get-Date) - [datetime]$lastSuccess).TotalHours, 1) } else { $null }

    $status = 'OK'
    $fix = ''
    if ($null -eq $hours -or $hours -gt $CriticalHours) {
        $status = 'CRITICAL'
        $fix = 'Find the cause with Get-AdReplicationFailureExplainer.ps1; check DNS, RPC ports and the partner DC.'
    }
    elseif ($hours -gt $WarnHours -or $result -ne 0) {
        $status = 'WARN'
        $fix = "Last result $result. Run: repadmin /showrepl $($link.Server) and Get-AdReplicationFailureExplainer.ps1."
    }
    [pscustomobject]@{
        Destination          = $link.Server
        SourcePartner        = $partnerName
        Partition            = Get-AdValue $link 'Partition'
        LastSuccess          = $lastSuccess
        HoursSinceSuccess    = $hours
        LastResult           = $result
        ConsecutiveFailures  = $failures
        Status               = $status
        Fix                  = $fix
    }
}

if ($links.Count -eq 0) {
    $results = @(Write-AdFinding -Area 'Health' -Check 'Replication links' -Target $target -Status 'UNKNOWN' -Detail 'No replication partner metadata returned.' -Fix 'A single-DC domain has no partners; otherwise check permissions and connectivity.')
}

Export-AdReport -InputObject $results -Title 'AD replication health' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
