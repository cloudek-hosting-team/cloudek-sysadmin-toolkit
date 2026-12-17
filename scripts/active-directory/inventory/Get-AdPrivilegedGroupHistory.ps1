<#
.SYNOPSIS
    Shows when members were added to or removed from privileged groups, from AD replication
    metadata (no audit log needed).

.DESCRIPTION
    Read-only. With linked-value replication (forest level 2003 or later) every value of a group's
    member attribute carries its own metadata: when it was first added, when it last changed, when
    it was removed and which DC made the change. Removed members stay visible until the tombstone
    lifetime expires. This script reads that metadata for privileged groups.
    Verdicts: WARN for additions or removals within the last -Days days (confirm they were
    approved), INFO for older entries.

.PARAMETER Group
    Groups to read. Default: Domain Admins, Enterprise Admins, Schema Admins, Administrators,
    Account Operators, Server Operators, Backup Operators, Print Operators, DnsAdmins,
    Group Policy Creator Owners.

.PARAMETER Days
    Changes newer than this are WARN. Default 30.

.PARAMETER Server
    Domain controller to read metadata from. Default: the PDC emulator.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdPrivilegedGroupHistory.ps1 -Days 7 | Where-Object Status -eq 'WARN'

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Metadata shows when and on which DC, not who: correlate with Security events 4728/4732/4756
    (member added) on that DC for the account that made the change.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$Group = @('Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators', 'Account Operators', 'Server Operators', 'Backup Operators', 'Print Operators', 'DnsAdmins', 'Group Policy Creator Owners'),
    [ValidateRange(1, 3650)]
    [int]$Days = 30,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

if (-not $Server) { $Server = (Get-ADDomain).PDCEmulator }
$since = (Get-Date).AddDays(-$Days)

function Get-RealDate($Value) { if ($Value -and ([datetime]$Value).Year -gt 1601) { [datetime]$Value } else { $null } }

$results = foreach ($name in $Group) {
    try { $groupObject = Get-ADGroup -Identity $name -Server $Server }
    catch { Write-Verbose "Group '$name' not found."; continue }
    $metadata = @(Get-ADReplicationAttributeMetadata -Object $groupObject.DistinguishedName -Server $Server -ShowAllLinkedValues -Properties member | Where-Object { (Get-AdValue $_ 'AttributeName') -eq 'member' -and (Get-AdValue $_ 'IsLinkValue') })
    foreach ($entry in $metadata) {
        $added = Get-RealDate (Get-AdValue $entry 'FirstOriginatingCreateTime')
        $removed = Get-RealDate (Get-AdValue $entry 'LastOriginatingDeleteTime')
        $changed = Get-RealDate (Get-AdValue $entry 'LastOriginatingChangeTime')
        $recent = ($added -and $added -ge $since) -or ($removed -and $removed -ge $since)
        [pscustomobject]@{
            Group     = $name
            Member    = ("$(Get-AdValue $entry 'AttributeValue')" -split '(?<!\\),')[0] -replace '^CN='
            State     = $(if ($removed) { 'removed' } else { 'member' })
            Added     = $added
            Removed   = $removed
            LastChange = $changed
            ChangedOn = ("$(Get-AdValue $entry 'LastOriginatingChangeDirectoryServerIdentity')" -split ',')[1] -replace '^CN='
            Status    = $(if ($recent) { 'WARN' } else { 'INFO' })
            Fix       = $(if ($recent) { 'Confirm the change was approved; check Security events 4728/4732/4756 on the DC that made it.' } else { '' })
        }
    }
}

Export-AdReport -InputObject $results -Title 'Privileged group membership history' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
