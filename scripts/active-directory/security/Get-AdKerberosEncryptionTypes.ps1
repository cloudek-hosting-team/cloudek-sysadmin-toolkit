<#
.SYNOPSIS
    Finds accounts, trusts and domain controllers that still depend on DES or RC4 for Kerberos.

.DESCRIPTION
    Read-only. msDS-SupportedEncryptionTypes bits: 0x1 DES-CBC-CRC, 0x2 DES-CBC-MD5, 0x4 RC4-HMAC,
    0x8 AES128, 0x10 AES256. Microsoft is removing RC4 as the default Kerberos encryption type for
    domain controllers during 2026 (see "Detect and remediate RC4 usage in Kerberos" on Microsoft
    Learn), so accounts that only work with RC4 will start to fail.
      CRITICAL  DES enabled, USE_DES_KEY_ONLY set, or RC4 without AES on an account;
      WARN      RC4 allowed alongside AES; a service account (SPN) whose password was last set
                before the domain gained AES support (it has no AES keys until the password is
                changed);
      INFO      trusts and per-DC DefaultDomainSupportedEncTypes values, for the record.
    "Before AES support" is estimated from the creation date of the Read-only Domain Controllers
    group, which is created when the domain is prepared for Windows Server 2008.

.PARAMETER IncludeDcRegistry
    Also read DefaultDomainSupportedEncTypes from each DC (needs admin rights on the DCs).

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdKerberosEncryptionTypes.ps1 | Where-Object Status -in 'CRITICAL', 'WARN'

.NOTES
    Minimum rights: Domain Users (read); -IncludeDcRegistry needs local admin on the DCs.
    Find remaining RC4 tickets with Security events 4768/4769 on DCs (Ticket Encryption Type 0x17).
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [switch]$IncludeDcRegistry,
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
$area = 'Security'

function Format-EncType([int]$Value) {
    $names = @()
    if ($Value -band 0x1) { $names += 'DES-CBC-CRC' }
    if ($Value -band 0x2) { $names += 'DES-CBC-MD5' }
    if ($Value -band 0x4) { $names += 'RC4' }
    if ($Value -band 0x8) { $names += 'AES128' }
    if ($Value -band 0x10) { $names += 'AES256' }
    if ($names.Count -eq 0) { return "0x{0:X}" -f $Value }
    return ("0x{0:X} ({1})" -f $Value, ($names -join ', '))
}

$aesSince = $null
try { $aesSince = (Get-ADGroup -Identity "$($domain.DomainSID.Value)-521" -Properties whenCreated @splat).whenCreated } catch { Write-Verbose 'Read-only Domain Controllers group not found.' }

$results = [System.Collections.Generic.List[object]]::new()
$objects = Get-ADObject -LDAPFilter '(&(|(objectCategory=person)(objectCategory=computer)(objectClass=msDS-GroupManagedServiceAccount))(|(msDS-SupportedEncryptionTypes=*)(servicePrincipalName=*)(userAccountControl:1.2.840.113556.1.4.803:=2097152)))' -Properties sAMAccountName, 'msDS-SupportedEncryptionTypes', userAccountControl, servicePrincipalName, pwdLastSet, objectClass @splat
foreach ($object in $objects) {
    $name = "$(Get-AdValue $object 'sAMAccountName')"
    if ($name -like 'krbtgt*') { continue }
    $uac = Get-AdValue $object 'userAccountControl'
    if (Test-AdUacFlag $uac 'AccountDisable') { continue }
    $raw = Get-AdValue $object 'msDS-SupportedEncryptionTypes'
    $types = if ($null -eq $raw) { $null } else { [int]$raw }
    $isUserService = $object.objectClass -eq 'user' -and @(Get-AdValue $object 'servicePrincipalName').Count -gt 0 -and -not (Test-AdUacFlag $uac 'WorkstationTrustAccount') -and -not (Test-AdUacFlag $uac 'ServerTrustAccount')

    if (Test-AdUacFlag $uac 'UseDesKeyOnly') {
        $results.Add((Write-AdFinding -Area $area -Check 'USE_DES_KEY_ONLY' -Target $name -Status 'CRITICAL' -Detail 'Account restricted to DES.' -Fix 'Clear "Use only Kerberos DES encryption types" and reset the password.'))
    }
    if ($null -ne $types -and $types -ne 0) {
        if ($types -band 0x3) {
            $results.Add((Write-AdFinding -Area $area -Check 'DES enabled' -Target $name -Status 'CRITICAL' -Detail (Format-EncType $types) -Fix 'Remove the DES bits; set 0x18 (AES only) once the service supports AES.'))
        }
        elseif (($types -band 0x4) -and -not ($types -band 0x18)) {
            $results.Add((Write-AdFinding -Area $area -Check 'RC4 only' -Target $name -Status 'CRITICAL' -Detail (Format-EncType $types) -Fix 'Enable AES (0x18), reset the password so AES keys exist, and test the service.'))
        }
        elseif ($types -band 0x4) {
            $results.Add((Write-AdFinding -Area $area -Check 'RC4 allowed' -Target $name -Status 'WARN' -Detail (Format-EncType $types) -Fix 'Remove RC4 (set 0x18) once events 4769 show no RC4 tickets for this account.'))
        }
    }
    if ($isUserService -and $aesSince) {
        $passwordSet = ConvertFrom-AdFileTime (Get-AdValue $object 'pwdLastSet')
        if ($passwordSet -and $passwordSet -lt $aesSince) {
            $results.Add((Write-AdFinding -Area $area -Check 'No AES keys (old password)' -Target $name -Status 'WARN' -Detail "Password set $($passwordSet.ToString('yyyy-MM-dd')), before AES support ($($aesSince.ToString('yyyy-MM-dd')))" -Fix 'Reset the service account password (or move to a gMSA) so AES keys are generated.'))
        }
    }
}

foreach ($trust in @(Get-ADObject -LDAPFilter '(objectClass=trustedDomain)' -Properties 'msDS-SupportedEncryptionTypes', trustPartner @splat)) {
    $raw = Get-AdValue $trust 'msDS-SupportedEncryptionTypes'
    $results.Add((Write-AdFinding -Area $area -Check 'Trust encryption types' -Target "$(Get-AdValue $trust 'trustPartner')" -Status $(if ($raw -and ([int]$raw -band 0x18)) { 'OK' } else { 'INFO' }) -Detail $(if ($null -eq $raw) { 'not set (RC4 assumed by older DCs)' } else { Format-EncType ([int]$raw) }) -Fix $(if (-not ($raw -and ([int]$raw -band 0x18))) { 'Tick "The other domain supports Kerberos AES Encryption" on the trust once both sides support AES.' } else { '' })))
}

if ($IncludeDcRegistry) {
    foreach ($dc in (Get-AdDomainControllerName -Server $Server)) {
        try {
            $value = Get-AdRegistryValue -ComputerName $dc -Key 'SYSTEM\CurrentControlSet\Services\KDC' -Name 'DefaultDomainSupportedEncTypes'
            $results.Add((Write-AdFinding -Area $area -Check 'DefaultDomainSupportedEncTypes' -Target $dc -Status 'INFO' -Detail $(if ($null -eq $value) { 'not set (Windows default for the installed update level)' } else { Format-EncType ([int]$value) })))
        }
        catch { $results.Add((Write-AdFinding -Area $area -Check 'DefaultDomainSupportedEncTypes' -Target $dc -Status 'UNKNOWN' -Detail $_.Exception.Message)) }
    }
}

if ($results.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'Kerberos encryption types' -Target $domain.DNSRoot -Status 'OK' -Detail 'No DES or RC4-only configuration found.')) }

Export-AdReport -InputObject $results -Title 'Kerberos encryption types' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
