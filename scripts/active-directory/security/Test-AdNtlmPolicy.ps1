<#
.SYNOPSIS
    Checks NTLM and LM settings on every domain controller and looks for NTLMv1 logons.

.DESCRIPTION
    Read-only. Registry values under HKLM\SYSTEM\CurrentControlSet\Control\Lsa:
      LmCompatibilityLevel  5 = send NTLMv2 only, refuse LM and NTLM (OK); 3-4 = WARN;
                            0-2 = CRITICAL (DC accepts LM/NTLMv1). Not set = 3 on current Windows.
      NoLMHash              1 = do not store LM hashes (OK); 0 = CRITICAL.
    Under ...\Services\Netlogon\Parameters it reports RestrictNTLMInDomain and AuditNTLMInDomain
    (INFO) so you can see whether NTLM auditing or blocking is in place.
    It also counts Security event 4624 logons with "NTLM V1" as the package in the last -Hours
    hours (the method in Microsoft's "Audit use of NTLMv1 on a domain controller") and lists the
    source workstations.

.PARAMETER ComputerName
    Domain controllers to check. Default: every DC in the domain.

.PARAMETER Hours
    How far back to search for NTLMv1 logons. Default 24.

.PARAMETER Server
    Domain controller or domain to query for the DC list.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Test-AdNtlmPolicy.ps1

.NOTES
    Minimum rights: local administrator on the DCs (registry over CIM, Security log).
    Before moving DCs to level 5, check the NTLMv1 list here: some older devices and services break.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string[]]$ComputerName,
    [ValidateRange(1, 720)]
    [int]$Hours = 24,
    [string]$Server,
    [string]$HtmlReport,
    [string]$CsvPath
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../common/AdToolkit.Common.ps1"
Import-Module ActiveDirectory

$lsa = 'SYSTEM\CurrentControlSet\Control\Lsa'
$netlogon = 'SYSTEM\CurrentControlSet\Services\Netlogon\Parameters'
$area = 'Security'

$results = foreach ($dc in (Get-AdDomainControllerName -ComputerName $ComputerName -Server $Server)) {
    try {
        $level = Get-AdRegistryValue -ComputerName $dc -Key $lsa -Name 'LmCompatibilityLevel'
        $effective = if ($null -eq $level) { 3 } else { [int]$level }
        $status = if ($effective -ge 5) { 'OK' } elseif ($effective -ge 3) { 'WARN' } else { 'CRITICAL' }
        Write-AdFinding -Area $area -Check 'LAN Manager authentication level' -Target $dc -Status $status -Detail $(if ($null -eq $level) { 'not set (3: send NTLMv2 only, accepts all)' } else { "$level" }) -Fix $(if ($status -ne 'OK') { 'After clearing NTLMv1 clients, set "Network security: LAN Manager authentication level" to "Send NTLMv2 response only. Refuse LM & NTLM" on DCs.' } else { '' })

        $noLm = Get-AdRegistryValue -ComputerName $dc -Key $lsa -Name 'NoLMHash'
        Write-AdFinding -Area $area -Check 'LM hash storage' -Target $dc -Status $(if ($null -eq $noLm -or $noLm -eq 1) { 'OK' } else { 'CRITICAL' }) -Detail $(if ($null -eq $noLm) { 'not set (default: not stored)' } else { "NoLMHash=$noLm" }) -Fix $(if ($noLm -eq 0) { 'Enable "Network security: Do not store LAN Manager hash value on next password change" and have passwords changed.' } else { '' })

        foreach ($name in 'RestrictNTLMInDomain', 'AuditNTLMInDomain') {
            $value = Get-AdRegistryValue -ComputerName $dc -Key $netlogon -Name $name
            Write-AdFinding -Area $area -Check $name -Target $dc -Status 'INFO' -Detail $(if ($null -eq $value) { 'not set' } else { "$value" })
        }
    }
    catch { Write-AdFinding -Area $area -Check 'NTLM registry' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }

    try {
        $events = @(Get-AdWinEvent -ComputerName $dc -FilterHashtable @{ LogName = 'Security'; Id = 4624; LmPackageName = 'NTLM V1'; StartTime = (Get-Date).AddHours(-$Hours) } -MaxEvents 500)
        if ($events.Count -eq 0) { Write-AdFinding -Area $area -Check 'NTLMv1 logons' -Target $dc -Status 'OK' -Detail "None in $Hours h (or logon auditing is off)." }
        else {
            $sources = @($events | ForEach-Object { $data = Get-AdEventData -EventRecord $_; "$($data['WorkstationName']) / $($data['TargetUserName'])" } | Sort-Object -Unique)
            Write-AdFinding -Area $area -Check 'NTLMv1 logons' -Target $dc -Status 'WARN' -Detail ("{0} logon(s): {1}" -f $events.Count, (($sources | Select-Object -First 20) -join '; ')) -Fix 'Update or reconfigure these clients to use NTLMv2 or Kerberos before raising the LAN Manager authentication level.'
        }
    }
    catch { Write-AdFinding -Area $area -Check 'NTLMv1 logons' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message }
}

Export-AdReport -InputObject $results -Title 'NTLM policy on domain controllers' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
