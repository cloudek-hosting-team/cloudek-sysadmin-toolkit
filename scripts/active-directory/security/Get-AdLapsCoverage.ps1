<#
.SYNOPSIS
    Shows which enabled computers have a LAPS-managed local administrator password (Windows LAPS
    or legacy Microsoft LAPS) and which passwords are overdue for rotation.

.DESCRIPTION
    Read-only. Reads only the password EXPIRATION attributes (msLAPS-PasswordExpirationTime for
    Windows LAPS, ms-Mcs-AdmPwdExpirationTime for legacy LAPS). It never reads a password.
    The schema is checked first, so the script works whether one, both or neither are deployed.
    Domain controllers are skipped (they have no local SAM accounts; Windows LAPS can back up the
    DSRM password instead).
    Verdicts per computer: WARN when no LAPS password is recorded or the expiry is more than
    -GraceDays in the past. A summary row gives coverage; below 90% is WARN, below 50% CRITICAL.

.PARAMETER GraceDays
    Days past expiry before a password counts as overdue. Default 7.

.PARAMETER IncludeCompliant
    Also output a row for each covered computer.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdLapsCoverage.ps1 -CsvPath .\laps.csv

.NOTES
    Minimum rights: read access to the expiration attributes (Domain Users can read them by
    default; the password attributes themselves stay protected).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 365)]
    [int]$GraceDays = 7,
    [switch]$IncludeCompliant,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$splat = Get-AdServerSplat -Server $Server
$area = 'Security'
$schema = (Get-ADRootDSE @splat).schemaNamingContext
$present = @(Get-ADObject -SearchBase $schema -LDAPFilter '(|(lDAPDisplayName=msLAPS-PasswordExpirationTime)(lDAPDisplayName=ms-Mcs-AdmPwdExpirationTime))' -Properties lDAPDisplayName @splat | ForEach-Object { $_.lDAPDisplayName })
$results = [System.Collections.Generic.List[object]]::new()

if ($present.Count -eq 0) {
    $results.Add((Write-AdFinding -Area $area -Check 'LAPS deployed' -Target '(schema)' -Status 'CRITICAL' -Detail 'Neither Windows LAPS nor legacy LAPS attributes exist in the schema.' -Fix 'Deploy Windows LAPS (built into current Windows): Update-LapsADSchema, grant computers self-permission, then enable the policy.'))
}
else {
    $properties = @('userAccountControl', 'OperatingSystem') + $present
    $computers = @(Get-ADComputer -Filter 'Enabled -eq $true' -Properties $properties @splat | Where-Object { -not (Test-AdUacFlag (Get-AdValue $_ 'userAccountControl') 'ServerTrustAccount') -and -not (Test-AdUacFlag (Get-AdValue $_ 'userAccountControl') 'PartialSecretsAccount') })
    $covered = 0
    foreach ($computer in $computers) {
        $expiry = $null
        $source = ''
        foreach ($attribute in 'msLAPS-PasswordExpirationTime', 'ms-Mcs-AdmPwdExpirationTime') {
            $value = Get-AdValue $computer $attribute
            if ($value) { $expiry = ConvertFrom-AdFileTime $value; $source = if ($attribute -like 'msLAPS*') { 'Windows LAPS' } else { 'Legacy LAPS' }; break }
        }
        if ($null -eq $expiry) {
            $results.Add((Write-AdFinding -Area $area -Check 'LAPS password' -Target $computer.Name -Status 'WARN' -Detail "No LAPS password recorded ($(Get-AdValue $computer 'OperatingSystem'))" -Fix 'Apply the LAPS policy to this computer and check the LAPS event log on it.'))
            continue
        }
        $covered++
        if ($expiry -lt (Get-Date).AddDays(-$GraceDays)) {
            $results.Add((Write-AdFinding -Area $area -Check 'LAPS password' -Target $computer.Name -Status 'WARN' -Detail "$source password expired $($expiry.ToString('yyyy-MM-dd'))" -Fix 'The computer has not rotated its password: it may be offline or the policy/permissions changed.'))
        }
        elseif ($IncludeCompliant) {
            $results.Add((Write-AdFinding -Area $area -Check 'LAPS password' -Target $computer.Name -Status 'OK' -Detail "$source, expires $($expiry.ToString('yyyy-MM-dd'))"))
        }
    }
    $percent = if ($computers.Count) { [math]::Round(($covered / $computers.Count) * 100, 1) } else { 100 }
    $status = if ($percent -lt 50) { 'CRITICAL' } elseif ($percent -lt 90) { 'WARN' } else { 'OK' }
    $results.Insert(0, (Write-AdFinding -Area $area -Check 'LAPS coverage' -Target '(domain)' -Status $status -Detail "$covered of $($computers.Count) enabled non-DC computers ($percent%); schema: $($present -join ', ')" -Fix $(if ($status -ne 'OK') { 'Link the LAPS policy to every OU with computers; start with servers and admin workstations.' } else { '' })))
}

Export-AdReport -InputObject $results -Title 'LAPS coverage' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
