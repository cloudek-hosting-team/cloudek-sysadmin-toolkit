<#
.SYNOPSIS
    Reports the Active Directory schema version (and the Exchange schema version when present)
    and the Windows Server release it corresponds to.

.DESCRIPTION
    Read-only. objectVersion on the schema naming context:
      13 Windows 2000 | 30 Server 2003 | 31 Server 2003 R2 | 44 Server 2008 | 47 Server 2008 R2
      56 Server 2012 | 69 Server 2012 R2 | 87 Server 2016 | 88 Server 2019 / 2022 | 91 Server 2025
    (Microsoft Learn, "Schema updates in Windows Server"). The Exchange schema (rangeUpper on
    ms-Exch-Schema-Version-Pt) is reported when Exchange has extended the schema.
    With -TargetRelease it says whether adprep /forestprep is still needed for that release.

.PARAMETER TargetRelease
    Windows Server release you plan to add as a DC: 2016, 2019, 2022 or 2025.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdSchemaVersion.ps1 -TargetRelease 2025

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Schema updates need Schema Admins and Enterprise Admins and cannot be undone: back up first.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateSet('2016', '2019', '2022', '2025')]
    [string]$TargetRelease,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$names = @{ 13 = 'Windows 2000 Server'; 30 = 'Windows Server 2003'; 31 = 'Windows Server 2003 R2'; 44 = 'Windows Server 2008'; 47 = 'Windows Server 2008 R2'; 56 = 'Windows Server 2012'; 69 = 'Windows Server 2012 R2'; 87 = 'Windows Server 2016'; 88 = 'Windows Server 2019 / 2022'; 91 = 'Windows Server 2025' }
$required = @{ '2016' = 87; '2019' = 88; '2022' = 88; '2025' = 91 }

$splat = Get-AdServerSplat -Server $Server
$schemaNc = (Get-ADRootDSE @splat).schemaNamingContext
$version = [int](Get-ADObject -Identity $schemaNc -Properties objectVersion @splat).objectVersion
$results = [System.Collections.Generic.List[object]]::new()
$label = if ($names.ContainsKey($version)) { $names[$version] } else { 'unrecognised' }
$results.Add((Write-AdFinding -Area 'Upgrade' -Check 'AD schema version' -Target $schemaNc -Status 'INFO' -Detail "$version ($label)"))

if ($TargetRelease) {
    $need = $required[$TargetRelease]
    $results.Add((Write-AdFinding -Area 'Upgrade' -Check "Schema ready for Windows Server $TargetRelease" -Target $schemaNc -Status $(if ($version -ge $need) { 'OK' } else { 'WARN' }) -Detail "have $version, need $need" -Fix $(if ($version -lt $need) { 'Promotion runs adprep automatically when you are Schema Admin + Enterprise Admin, or run adprep /forestprep and /domainprep from the new media first (after a system state backup).' } else { '' })))
}

try {
    $exchange = Get-ADObject -Identity "CN=ms-Exch-Schema-Version-Pt,$schemaNc" -Properties rangeUpper @splat
    $results.Add((Write-AdFinding -Area 'Upgrade' -Check 'Exchange schema version' -Target 'ms-Exch-Schema-Version-Pt' -Status 'INFO' -Detail "rangeUpper $(Get-AdValue $exchange 'rangeUpper')"))
}
catch { Write-Verbose 'Exchange schema not present.' }

Export-AdReport -InputObject $results -Title 'Schema version' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
