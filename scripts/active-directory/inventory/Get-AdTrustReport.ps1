<#
.SYNOPSIS
    Lists every trust of the domain with its direction and type, and checks its security settings.

.DESCRIPTION
    Read-only. Reads trustedDomain objects (trustDirection, trustType, trustAttributes as defined
    in MS-ADTS) and reports for each trust that lets users from the other side in (outbound or
    two-way):
      CRITICAL  external trust without SID filtering (TRUST_ATTRIBUTE_QUARANTINED_DOMAIN 0x4 not
                set): SID history from the other domain is accepted, including admin SIDs;
      WARN      forest trust with TRUST_ATTRIBUTE_TREAT_AS_EXTERNAL (0x40, set by
                "netdom trust /enablesidhistory:yes"): SID history from the other forest is accepted;
      WARN      TGT delegation enabled across the trust (0x800);
      WARN      trust object not changed for 90+ days (trust passwords normally change every
                30 days, so the trust may be broken or unused);
      INFO      selective authentication off (every user of the other side counts as
                Authenticated Users here).
    Trusts inside the forest (0x20) are listed as INFO.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdTrustReport.ps1

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
    Test that a trust works with: nltest /sc_verify:<trusted domain> (on a DC of this domain).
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
$area = 'Inventory'
$directions = @{ 0 = 'Disabled'; 1 = 'Inbound (they trust us)'; 2 = 'Outbound (we trust them)'; 3 = 'Two-way' }
$types = @{ 1 = 'Downlevel (Windows NT / NetBIOS)'; 2 = 'Uplevel (Active Directory)'; 3 = 'MIT Kerberos realm'; 4 = 'DCE' }

$trusts = @(Get-ADObject -LDAPFilter '(objectClass=trustedDomain)' -Properties trustPartner, trustDirection, trustType, trustAttributes, whenChanged @splat)
$results = [System.Collections.Generic.List[object]]::new()
foreach ($trust in $trusts) {
    $partner = "$(Get-AdValue $trust 'trustPartner')"
    $direction = [int](Get-AdValue $trust 'trustDirection')
    $attributes = [int](Get-AdValue $trust 'trustAttributes')
    $withinForest = [bool]($attributes -band 0x20)
    $forestTrust = [bool]($attributes -band 0x8)
    $kind = if ($withinForest) { 'Within forest' } elseif ($forestTrust) { 'Forest' } else { 'External' }
    $summary = "{0}; {1}; {2}" -f $kind, $directions[$direction], $types[[int](Get-AdValue $trust 'trustType')]
    $results.Add((Write-AdFinding -Area $area -Check 'Trust' -Target $partner -Status 'INFO' -Detail ("{0}; attributes 0x{1:X}" -f $summary, $attributes)))
    if ($withinForest -or $direction -notin 2, 3) { continue }

    if (-not $forestTrust -and -not ($attributes -band 0x4)) {
        $results.Add((Write-AdFinding -Area $area -Check 'SID filtering' -Target $partner -Status 'CRITICAL' -Detail 'External trust without quarantine (SID filtering off).' -Fix 'Enable SID filtering: netdom trust <this domain> /domain:<partner> /quarantine:yes (after migrations that needed SID history are finished).'))
    }
    if ($forestTrust -and ($attributes -band 0x40)) {
        $results.Add((Write-AdFinding -Area $area -Check 'SID history across forest trust' -Target $partner -Status 'WARN' -Detail 'TREAT_AS_EXTERNAL set (SID history enabled).' -Fix 'Turn it off when migrations are complete: netdom trust <this forest> /domain:<partner> /enablesidhistory:no.'))
    }
    if ($attributes -band 0x800) {
        $results.Add((Write-AdFinding -Area $area -Check 'TGT delegation across trust' -Target $partner -Status 'WARN' -Detail 'CROSS_ORGANIZATION_ENABLE_TGT_DELEGATION set.' -Fix 'Disable TGT delegation across the trust unless an application needs unconstrained delegation over it.'))
    }
    if ($forestTrust -and -not ($attributes -band 0x10)) {
        $results.Add((Write-AdFinding -Area $area -Check 'Selective authentication' -Target $partner -Status 'INFO' -Detail 'Off: users of the other forest are Authenticated Users here.' -Fix 'Consider selective authentication for partner forests and grant "Allowed to authenticate" per server.'))
    }
    $changed = Get-AdValue $trust 'whenChanged'
    if ($changed -and ((Get-Date) - [datetime]$changed).TotalDays -gt 90) {
        $results.Add((Write-AdFinding -Area $area -Check 'Trust password age' -Target $partner -Status 'WARN' -Detail "Trust object last changed $([datetime]$changed)" -Fix 'Verify the trust (nltest /sc_verify) and remove it if the partner is gone.'))
    }
}
if ($trusts.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Trust' -Target '(domain)' -Status 'OK' -Detail 'No trusts.')) }

Export-AdReport -InputObject $results -Title 'Trusts' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
