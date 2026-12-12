using namespace System.Net

# HTTP-triggered, read-only function: GET /api/EmailAuthCheck?domain=contoso.com
# Returns MX, SPF and DMARC findings as JSON. Public DNS lookups only; no secrets, no writes.
param($Request, $TriggerMetadata)

$null = $TriggerMetadata  # required by the runtime signature; unused here

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Send-Json {
    param([int]$Status, $Body)
    Push-OutputBinding -Name Response -Value ([HttpResponseContext]@{
        StatusCode  = [HttpStatusCode]$Status
        ContentType = 'application/json'
        Body        = ($Body | ConvertTo-Json -Depth 5)
    })
}

# Input validation: treat every query value as untrusted.
$domain = [string]$Request.Query.domain
if ($domain -notmatch '^(?=.{4,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$') {
    Send-Json -Status 400 -Body @{ error = 'Provide a valid domain, for example ?domain=contoso.com' }
    return
}

# Resolve-DnsName is Windows-only; this function targets a Windows Function App plan.
# On Linux plans, replace the lookups with a DNS-over-HTTPS call (for example 1.1.1.1/dns-query).
function Get-Txt {
    param([string]$Name)
    try {
        Resolve-DnsName -Name $Name -Type TXT -ErrorAction Stop |
            Where-Object { $_.Type -eq 'TXT' } |
            ForEach-Object { $_.Strings -join '' }
    }
    catch { @() }
}

try {
    $mx = @(Resolve-DnsName -Name $domain -Type MX -ErrorAction SilentlyContinue | Where-Object { $_.Type -eq 'MX' } |
        ForEach-Object { "$($_.Preference) $($_.NameExchange)" })
    $spf = @(Get-Txt -Name $domain | Where-Object { $_ -like 'v=spf1*' })
    $dmarc = @(Get-Txt -Name "_dmarc.$domain" | Where-Object { $_ -like 'v=DMARC1*' })

    $findings = New-Object System.Collections.Generic.List[string]
    if ($mx.Count -eq 0) { $findings.Add('No MX record: the domain cannot receive mail.') }
    if ($spf.Count -eq 0) { $findings.Add('No SPF record.') }
    elseif ($spf.Count -gt 1) { $findings.Add('More than one SPF record: SPF is invalid.') }
    if ($dmarc.Count -eq 0) { $findings.Add('No DMARC record.') }
    elseif ($dmarc[0] -match 'p=none') { $findings.Add('DMARC is monitoring only (p=none).') }

    Send-Json -Status 200 -Body @{
        domain   = $domain
        mx       = $mx
        spf      = $spf
        dmarc    = $dmarc
        findings = @($findings)
        note     = 'DNS check only. It does not prove mail delivery.'
    }
}
catch {
    Send-Json -Status 500 -Body @{ error = 'Lookup failed.' }
}
