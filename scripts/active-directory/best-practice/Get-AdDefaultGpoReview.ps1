<#
.SYNOPSIS
    Reviews the Default Domain Policy and Default Domain Controllers Policy: present, linked,
    enabled, versions in step between AD and SYSVOL, and not used for unrelated settings.

.DESCRIPTION
    Read-only. Works from AD and SYSVOL directly, so the GroupPolicy module is not needed.
      Default Domain Policy             {31B2F340-016D-11D2-945F-00C04FB984F9}, linked to the domain
      Default Domain Controllers Policy {6AC1786C-016F-11D2-945F-00C04fB984F9}, linked to the
                                        Domain Controllers OU
    Verdicts:
      CRITICAL  missing, not linked where it belongs, or link/GPO disabled;
      WARN      AD and SYSVOL versions differ (replication problem), or the GPO carries
                client-side extensions beyond Security, Registry and EFS recovery, or user
                settings (Microsoft recommends keeping these two GPOs to their default purpose
                and putting other settings in new GPOs);
      INFO      last change date.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdDefaultGpoReview.ps1

.NOTES
    Minimum rights: Domain Users (read AD and SYSVOL).
    If a default GPO is lost or damaged, dcgpofix can recreate it (only as a last resort: it
    resets all settings in it).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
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
$area = 'Best practice'
$allowedCse = @('{35378EAC-683F-11D2-A89A-00C04FBBCFA2}', '{827D319E-6EAC-11D2-A4EA-00C04F79F83A}', '{B1BE8D72-6EAC-11D2-A4EA-00C04F79F83A}')
$defaults = @(
    @{ Name = 'Default Domain Policy'; Guid = '{31B2F340-016D-11D2-945F-00C04FB984F9}'; LinkedTo = $domain.DistinguishedName }
    @{ Name = 'Default Domain Controllers Policy'; Guid = '{6AC1786C-016F-11D2-945F-00C04FB984F9}'; LinkedTo = $domain.DomainControllersContainer }
)

$results = foreach ($gpo in $defaults) {
    $dn = "CN=$($gpo.Guid),CN=Policies,CN=System,$($domain.DistinguishedName)"
    try { $object = Get-ADObject -Identity $dn -Properties versionNumber, flags, gPCMachineExtensionNames, gPCUserExtensionNames, whenChanged @splat }
    catch {
        Write-AdFinding -Area $area -Check 'Exists' -Target $gpo.Name -Status 'CRITICAL' -Detail $_.Exception.Message -Fix 'Restore the GPO from a GPO backup; use dcgpofix only as a last resort.'
        continue
    }
    Write-AdFinding -Area $area -Check 'Exists' -Target $gpo.Name -Status 'OK' -Detail $gpo.Guid

    $flags = [int](Get-AdValue $object 'flags')
    Write-AdFinding -Area $area -Check 'GPO enabled' -Target $gpo.Name -Status $(if ($flags -eq 0) { 'OK' } else { 'CRITICAL' }) -Detail "flags=$flags (1 user part off, 2 computer part off, 3 all off)" -Fix $(if ($flags -ne 0) { 'Re-enable the GPO settings unless this was a deliberate, documented change.' } else { '' })

    $container = Get-ADObject -Identity $gpo.LinkedTo -Properties gPLink @splat
    $link = [regex]::Match("$(Get-AdValue $container 'gPLink')", "\[LDAP://[^\]]*$([regex]::Escape($gpo.Guid))[^\]]*;(?<opt>\d)\]", 'IgnoreCase')
    if (-not $link.Success) { Write-AdFinding -Area $area -Check 'Linked' -Target $gpo.Name -Status 'CRITICAL' -Detail "Not linked to $($gpo.LinkedTo)" -Fix 'Link it back where it belongs.' }
    elseif ([int]$link.Groups['opt'].Value -band 1) { Write-AdFinding -Area $area -Check 'Linked' -Target $gpo.Name -Status 'CRITICAL' -Detail 'Link is disabled.' -Fix 'Enable the link.' }
    else { Write-AdFinding -Area $area -Check 'Linked' -Target $gpo.Name -Status 'OK' -Detail $gpo.LinkedTo }

    $adVersion = [int](Get-AdValue $object 'versionNumber')
    try {
        $ini = Get-Content -LiteralPath "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)\Policies\$($gpo.Guid)\GPT.INI" -ErrorAction Stop
        $sysvolVersion = [int](($ini | Where-Object { $_ -match '^\s*Version\s*=\s*(\d+)' } | Select-Object -First 1) -replace '^\s*Version\s*=\s*', '')
        Write-AdFinding -Area $area -Check 'AD and SYSVOL version' -Target $gpo.Name -Status $(if ($adVersion -eq $sysvolVersion) { 'OK' } else { 'WARN' }) -Detail "AD $adVersion / SYSVOL $sysvolVersion" -Fix $(if ($adVersion -ne $sysvolVersion) { 'Versions differ: check AD and SYSVOL (DFSR) replication.' } else { '' })
    }
    catch { Write-AdFinding -Area $area -Check 'AD and SYSVOL version' -Target $gpo.Name -Status 'UNKNOWN' -Detail $_.Exception.Message }

    $machineCse = @([regex]::Matches("$(Get-AdValue $object 'gPCMachineExtensionNames')", '\[(\{[0-9A-Fa-f\-]{36}\})') | ForEach-Object { $_.Groups[1].Value.ToUpperInvariant() })
    $extra = @($machineCse | Where-Object { $allowedCse -notcontains $_ })
    $userCse = "$(Get-AdValue $object 'gPCUserExtensionNames')"
    if ($extra.Count -gt 0 -or $userCse.Trim()) {
        Write-AdFinding -Area $area -Check 'Used only for its default purpose' -Target $gpo.Name -Status 'WARN' -Detail ("Extra computer extensions: {0}; user extensions: {1}" -f ($(if ($extra.Count) { $extra -join ' ' } else { 'none' })), $(if ($userCse.Trim()) { 'yes' } else { 'none' })) -Fix 'Move the extra settings into dedicated GPOs; keep the default GPOs to account policies (domain) and DC security settings.'
    }
    else { Write-AdFinding -Area $area -Check 'Used only for its default purpose' -Target $gpo.Name -Status 'OK' -Detail 'Security / Registry / EFS settings only.' }
    Write-AdFinding -Area $area -Check 'Last changed' -Target $gpo.Name -Status 'INFO' -Detail "$(Get-AdValue $object 'whenChanged')"
}

Export-AdReport -InputObject $results -Title 'Default GPO review' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
