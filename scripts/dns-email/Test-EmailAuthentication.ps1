<#
.SYNOPSIS
    Checks a domain's MX, SPF, DMARC and Microsoft 365 DKIM records.

.DESCRIPTION
    Read-only. Does public DNS lookups only and prints a pass/warn/fail summary for MX, SPF,
    DMARC and the two Microsoft 365 DKIM selectors. Works for any domain. DKIM selectors other
    than selector1/selector2 can be passed with -Selector.

    A DNS check cannot prove delivery. Always confirm with a real test message as well.

.PARAMETER Domain
    Domain to check, for example contoso.com.

.PARAMETER Selector
    DKIM selector names to test. Default: selector1, selector2 (Microsoft 365).

.PARAMETER DnsServer
    Optional resolver, for example 1.1.1.1. Default: the system resolver.

.EXAMPLE
    .\Test-EmailAuthentication.ps1 -Domain contoso.com

.NOTES
    Uses Resolve-DnsName (Windows PowerShell 5.1 or PowerShell 7 on Windows).
    Status: syntax-checked and linted; compare results with a second tool before acting.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidatePattern('^[A-Za-z0-9.-]+\.[A-Za-z]{2,}$')]
    [string]$Domain,
    [string[]]$Selector = @('selector1', 'selector2'),
    [string]$DnsServer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Resolve-Safe {
    param([string]$Name, [string]$Type, [string]$Server)
    try {
        $lookup = @{ Name = $Name; Type = $Type; ErrorAction = 'Stop' }
        if ($Server) { $lookup.Server = $Server }
        Resolve-DnsName @lookup
    }
    catch { $null }
}

$results = New-Object System.Collections.Generic.List[object]
function Add-Result {
    param([string]$Check, [string]$Status, [string]$Detail)
    $results.Add([pscustomobject]@{ Check = $Check; Status = $Status; Detail = $Detail })
}

# MX
$mx = Resolve-Safe -Name $Domain -Type MX -Server $DnsServer | Where-Object { $_.Type -eq 'MX' }
if ($mx) { Add-Result 'MX' 'PASS' ((@($mx) | ForEach-Object { "$($_.Preference) $($_.NameExchange)" }) -join '; ') }
else { Add-Result 'MX' 'FAIL' 'No MX record found' }

# SPF
$txt = Resolve-Safe -Name $Domain -Type TXT -Server $DnsServer | Where-Object { $_.Type -eq 'TXT' }
$spf = @($txt | ForEach-Object { $_.Strings -join '' } | Where-Object { $_ -like 'v=spf1*' })
if ($spf.Count -eq 0) { Add-Result 'SPF' 'FAIL' 'No SPF record' }
elseif ($spf.Count -gt 1) { Add-Result 'SPF' 'FAIL' 'More than one SPF record (invalid)' }
elseif ($spf[0] -match '\s-all\s*$') { Add-Result 'SPF' 'PASS' $spf[0] }
elseif ($spf[0] -match '\s~all\s*$') { Add-Result 'SPF' 'WARN' "Soft fail (~all): $($spf[0])" }
else { Add-Result 'SPF' 'WARN' "No strict -all ending: $($spf[0])" }

# DMARC
$dmarcTxt = Resolve-Safe -Name "_dmarc.$Domain" -Type TXT -Server $DnsServer | Where-Object { $_.Type -eq 'TXT' }
$dmarc = @($dmarcTxt | ForEach-Object { $_.Strings -join '' } | Where-Object { $_ -like 'v=DMARC1*' })
if ($dmarc.Count -eq 0) { Add-Result 'DMARC' 'FAIL' 'No DMARC record' }
elseif ($dmarc[0] -match 'p=(reject|quarantine)') { Add-Result 'DMARC' 'PASS' $dmarc[0] }
else { Add-Result 'DMARC' 'WARN' "Policy is monitoring only (p=none): $($dmarc[0])" }

# DKIM
foreach ($name in $Selector) {
    $fqdn = "$name._domainkey.$Domain"
    $cname = Resolve-Safe -Name $fqdn -Type CNAME -Server $DnsServer | Where-Object { $_.Type -eq 'CNAME' }
    $key = Resolve-Safe -Name $fqdn -Type TXT -Server $DnsServer | Where-Object { $_.Type -eq 'TXT' }
    if ($cname) { Add-Result "DKIM $name" 'PASS' "CNAME -> $($cname[0].NameHost)" }
    elseif ($key) { Add-Result "DKIM $name" 'PASS' 'TXT key published' }
    else { Add-Result "DKIM $name" 'WARN' 'Not found (fine if you use a different selector)' }
}

$results | Format-Table -AutoSize -Wrap
