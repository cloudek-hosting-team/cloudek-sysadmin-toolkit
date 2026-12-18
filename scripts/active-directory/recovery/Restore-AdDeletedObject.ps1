<#
.SYNOPSIS
    Finds deleted objects in the AD Recycle Bin and, only when asked, restores them. DRY RUN BY
    DEFAULT: without -Restore nothing is changed.

.DESCRIPTION
    Lists deleted objects that match -Name (wildcards allowed, matched on the last known name and
    sAMAccountName) or -ObjectGuid, deleted after -DeletedAfter, with their last known parent.
    Each row says WOULD RESTORE (dry run) or RESTORED / FAILED.
    With -Restore it calls Restore-ADObject for each match, parents first when -IncludeParents is
    given (an object cannot be restored into a deleted OU). Every restore goes through
    ShouldProcess with ConfirmImpact High, so you are asked to confirm each one unless you pass
    -Confirm:$false, and -WhatIf shows what would happen without changing anything.
    Without the Recycle Bin, deleted objects are tombstones that have lost most attributes; the
    script refuses to restore them (use an authoritative restore from backup instead).

.PARAMETER Name
    Name to search for; * wildcards allowed (for example "jsmith" or "Sales*").

.PARAMETER ObjectGuid
    Exact objectGUID of the deleted object.

.PARAMETER DeletedAfter
    Only objects deleted after this time. Default: 30 days ago.

.PARAMETER IncludeParents
    Also restore deleted parent containers (OUs) first.

.PARAMETER Restore
    Actually restore. Without it the script only reports what it would restore.

.PARAMETER Server
    Domain controller or domain to use.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Restore-AdDeletedObject.ps1 -Name 'jsmith'
    Dry run: shows the deleted jsmith object and where it would be restored. Changes nothing.

.EXAMPLE
    .\Restore-AdDeletedObject.ps1 -Name 'Sales*' -IncludeParents -Restore -WhatIf
    Shows the restore operations, still without changing anything.

.EXAMPLE
    .\Restore-AdDeletedObject.ps1 -ObjectGuid 5f3c2a1e-0000-0000-0000-000000000000 -Restore
    Restores one object after asking for confirmation.

.NOTES
    Minimum rights: listing needs read access to the Deleted Objects container (Domain Admins by
    default); restoring needs Domain Admins or delegated "Reanimate Tombstones" plus write access
    to the target OU.
    CHANGES THE DIRECTORY ONLY WITH -Restore (and confirmation). Group memberships held by the
    object are restored with it when the Recycle Bin was on at deletion time.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets (dry run and -WhatIf paths);
    not yet run against a live directory.
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High', DefaultParameterSetName = 'ByName')]
param(
    [Parameter(Mandatory, ParameterSetName = 'ByName')]
    [ValidatePattern('^[^()\\]{1,256}$')]
    [string]$Name,
    [Parameter(Mandatory, ParameterSetName = 'ByGuid')]
    [guid]$ObjectGuid,
    [datetime]$DeletedAfter = (Get-Date).AddDays(-30),
    [switch]$IncludeParents,
    [switch]$Restore,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$recycleBin = @((Get-ADOptionalFeature -Filter 'Name -eq "Recycle Bin Feature"' @splat).EnabledScopes).Count -gt 0
$properties = 'msDS-LastKnownRDN', 'lastKnownParent', 'whenChanged', 'objectClass', 'sAMAccountName', 'isDeleted'

if ($PSCmdlet.ParameterSetName -eq 'ByGuid') {
    $found = @(Get-ADObject -Identity $ObjectGuid -IncludeDeletedObjects -Properties $properties @splat)
}
else {
    # ValidatePattern already rejects ( ) and \, the other LDAP filter specials; * stays a wildcard.
    $found = @(Get-ADObject -LDAPFilter "(&(isDeleted=TRUE)(|(msDS-LastKnownRDN=$Name)(sAMAccountName=$Name)))" -IncludeDeletedObjects -Properties $properties @splat)
}
$found = @($found | Where-Object { (Get-AdValue $_ 'isDeleted') -and $_.whenChanged -ge $DeletedAfter })

$queue = [System.Collections.Generic.List[object]]::new()
foreach ($object in $found) {
    if ($IncludeParents) {
        $chain = [System.Collections.Generic.List[object]]::new()
        $parent = "$(Get-AdValue $object 'lastKnownParent')"
        while ($parent -match '\\0ADEL:') {
            $parentObject = Get-ADObject -Identity $parent -IncludeDeletedObjects -Properties $properties @splat
            $chain.Insert(0, $parentObject)
            $parent = "$(Get-AdValue $parentObject 'lastKnownParent')"
        }
        foreach ($p in $chain) { if (-not ($queue | Where-Object { $_.ObjectGUID -eq $p.ObjectGUID })) { $queue.Add($p) } }
    }
    if (-not ($queue | Where-Object { $_.ObjectGUID -eq $object.ObjectGUID })) { $queue.Add($object) }
}

$results = foreach ($object in $queue) {
    $label = "$(Get-AdValue $object 'msDS-LastKnownRDN') ($(@($object.objectClass)[-1]))"
    $parent = "$(Get-AdValue $object 'lastKnownParent')"
    $row = [ordered]@{
        Object        = $label
        ObjectGuid    = "$($object.ObjectGUID)"
        Deleted       = $object.whenChanged
        RestoreTo     = $parent
        Action        = ''
        Status        = 'INFO'
        Detail        = ''
    }
    if (-not $recycleBin) {
        $row.Action = 'NOT RESTORABLE'
        $row.Status = 'WARN'
        $row.Detail = 'Recycle Bin is off: this is a tombstone without most attributes. Use an authoritative restore from backup.'
    }
    elseif ($parent -match '\\0ADEL:' -and -not $IncludeParents) {
        $row.Action = 'NEEDS PARENT'
        $row.Status = 'WARN'
        $row.Detail = 'The parent container is deleted too: run again with -IncludeParents.'
    }
    elseif (-not $Restore) {
        $row.Action = 'WOULD RESTORE'
        $row.Detail = 'Dry run: add -Restore to restore.'
    }
    elseif ($PSCmdlet.ShouldProcess("$label -> $parent", 'Restore-ADObject')) {
        try {
            Restore-ADObject -Identity $object.ObjectGUID @splat
            $row.Action = 'RESTORED'
            $row.Status = 'OK'
        }
        catch {
            $row.Action = 'FAILED'
            $row.Status = 'CRITICAL'
            $row.Detail = $_.Exception.Message
        }
    }
    else {
        $row.Action = 'SKIPPED'
        $row.Detail = 'Not confirmed (or -WhatIf).'
    }
    [pscustomobject]$row
}
if ($queue.Count -eq 0) { $results = @(Write-AdFinding -Area 'Recovery' -Check 'Deleted objects' -Target $(if ($Name) { $Name } else { "$ObjectGuid" }) -Status 'INFO' -Detail "No deleted object matched since $DeletedAfter.") }

Export-AdReport -InputObject $results -Title 'Deleted object restore' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
