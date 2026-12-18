<#
.SYNOPSIS
    Checks MX, SPF, DKIM and DMARC for every accepted domain in Exchange Online, comparing the DKIM
    signing configuration in the tenant with what is published in DNS.

.DESCRIPTION
    Read-only. Test-EmailAuthentication.ps1 (in dns-email) checks one domain from DNS alone. This
    script starts from the tenant: it lists your accepted domains, reads each domain's DKIM signing
    configuration from Exchange Online, and checks the public DNS records that go with it.

      MX     points to Exchange Online Protection (*.mail.protection.outlook.com)?
      SPF    one v=spf1 record that includes spf.protection.outlook.com?
      DKIM   signing enabled in the tenant, and both selector CNAMEs published?
      DMARC  a record with p=quarantine or p=reject at 100 percent?

    Verdicts:
      CRITICAL  no SPF or more than one SPF record; no DMARC record
      WARN      MX not on Exchange Online (fine if you use a third-party gateway); SPF without the
                Microsoft include; DKIM off or a selector CNAME missing; DMARC p=none or pct < 100
      OK        as expected
      UNKNOWN   DNS could not be queried (Resolve-DnsName is Windows-only)

    The *.onmicrosoft.com domain is checked for DKIM only.

.PARAMETER Domain
    Check only these accepted domains.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-EmailAuthByAcceptedDomain.ps1

.EXAMPLE
    .\Get-EmailAuthByAcceptedDomain.ps1 -Domain contoso.example | Where-Object Status -ne 'OK'

.NOTES
    Module: ExchangeOnlineManagement 3.x (Get-AcceptedDomain, Get-DkimSigningConfig).
    Role: View-Only Organization Management, Security Reader or Global Reader.
    DNS lookups use Resolve-DnsName, which exists on Windows only (Windows PowerShell 5.1 or
    PowerShell 7 on Windows). On macOS or Linux the DNS checks return UNKNOWN and only the tenant
    DKIM setting is checked. Lookups go to your normal DNS resolver; nothing is sent to a third party.
    Get-DkimSigningConfig properties used: Domain, Enabled, Selector1CNAME, Selector2CNAME.
    Status: parsed, linted and tested with stubbed cmdlets; not run against a live tenant.
#>
[CmdletBinding()]
param(
    [string[]]$Domain,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module ExchangeOnlineManagement } catch { throw 'Install the module first: Install-Module ExchangeOnlineManagement -Scope CurrentUser' }
if (-not (Get-ConnectionInformation | Where-Object { $_.State -eq 'Connected' })) { Connect-ExchangeOnline -ShowBanner:$false }

$canResolve = [bool](Get-Command Resolve-DnsName -ErrorAction SilentlyContinue)
if (-not $canResolve) { Write-Warning 'Resolve-DnsName is not available on this system: DNS checks will show UNKNOWN. Run on Windows for the full check.' }

function Resolve-Record([string]$Name, [string]$Type) {
    if (-not $canResolve) { return $null }
    # The leading comma keeps an empty result as an empty array instead of $null (which means "no DNS").
    try { , @(Resolve-DnsName -Name $Name -Type $Type -DnsOnly -ErrorAction Stop | Where-Object { "$($_.Type)" -eq $Type }) }
    catch { , @() }
}

$rows = [System.Collections.Generic.List[object]]::new()
function Add-Row([string]$Name, [string]$Check, [string]$Status, [string]$Value, [string]$Hint) {
    $rows.Add([pscustomobject]@{ Status = $Status; Domain = $Name; Check = $Check; Value = $Value; Hint = $(if ($Status -eq 'OK') { '' } else { $Hint }) })
}
$noDns = 'Run this script on Windows, or check the record with nslookup or the Cloudek email health check.'

$domains = @(Get-AcceptedDomain | ForEach-Object { "$($_.DomainName)".ToLowerInvariant() })
if ($Domain) { $domains = @($domains | Where-Object { $_ -in @($Domain | ForEach-Object { $_.ToLowerInvariant() }) }) }
if (-not $domains.Count) { Write-Warning 'No matching accepted domains were found, so nothing was checked.' }

foreach ($name in $domains) {
    $isInitial = $name -like '*.onmicrosoft.com'
    if (-not $isInitial) {
        $mx = Resolve-Record $name 'MX'
        if ($null -eq $mx) { Add-Row $name 'MX' 'UNKNOWN' '' $noDns }
        elseif (-not $mx.Count) { Add-Row $name 'MX' 'WARN' 'none' 'No MX record: the domain cannot receive mail. Fine only for a send-only domain.' }
        else {
            $hosts = @($mx | ForEach-Object { "$($_.NameExchange)" })
            Add-Row $name 'MX' $(if ($hosts -match 'mail\.protection\.outlook\.com$') { 'OK' } else { 'WARN' }) ($hosts -join ', ') `
                'MX does not point to Exchange Online Protection. Fine with a third-party gateway; make sure Enhanced Filtering is set up.'
        }

        $txt = Resolve-Record $name 'TXT'
        if ($null -eq $txt) { Add-Row $name 'SPF' 'UNKNOWN' '' $noDns }
        else {
            $spf = @($txt | ForEach-Object { (@($_.Strings) -join '') } | Where-Object { $_ -match '^v=spf1' })
            if (-not $spf.Count) { Add-Row $name 'SPF' 'CRITICAL' 'none' 'Publish: v=spf1 include:spf.protection.outlook.com -all (add your other senders).' }
            elseif ($spf.Count -gt 1) { Add-Row $name 'SPF' 'CRITICAL' ($spf -join ' | ') 'More than one SPF record makes SPF fail: merge them into one.' }
            else { Add-Row $name 'SPF' $(if ($spf[0] -match 'include:spf\.protection\.outlook\.com') { 'OK' } else { 'WARN' }) $spf[0] 'Add include:spf.protection.outlook.com so mail sent from Microsoft 365 passes SPF.' }
        }

        $dmarcRecords = Resolve-Record "_dmarc.$name" 'TXT'
        if ($null -eq $dmarcRecords) { Add-Row $name 'DMARC' 'UNKNOWN' '' $noDns }
        else {
            $dmarc = @($dmarcRecords | ForEach-Object { (@($_.Strings) -join '') } | Where-Object { $_ -match '^v=DMARC1' }) | Select-Object -First 1
            if (-not $dmarc) { Add-Row $name 'DMARC' 'CRITICAL' 'none' 'Publish a DMARC record, starting with v=DMARC1; p=none; rua=mailto:... and move to quarantine or reject.' }
            else {
                $policy = if ($dmarc -match '(?:^|;)\s*p=(\w+)') { $Matches[1].ToLowerInvariant() } else { 'missing' }
                $pct = if ($dmarc -match '(?:^|;)\s*pct=(\d+)') { [int]$Matches[1] } else { 100 }
                $status = if ($policy -in 'quarantine', 'reject' -and $pct -ge 100) { 'OK' } else { 'WARN' }
                Add-Row $name 'DMARC' $status $dmarc 'Move the DMARC policy to p=quarantine or p=reject at pct=100 once reports show your senders pass.'
            }
        }
    }

    $dkim = $null
    try { $dkim = Get-DkimSigningConfig -Identity $name } catch { $dkim = $null }
    if (-not $dkim) { Add-Row $name 'DKIM (tenant)' 'WARN' 'no signing configuration' 'Create and enable DKIM signing for this domain in the Defender portal (Email authentication settings).' }
    else {
        Add-Row $name 'DKIM (tenant)' $(if ($dkim.Enabled) { 'OK' } else { 'WARN' }) "Enabled = $($dkim.Enabled)" 'Publish the two selector CNAMEs, then enable DKIM signing for the domain.'
        if (-not $isInitial) {
            foreach ($selector in 'selector1', 'selector2') {
                $cname = Resolve-Record "$selector._domainkey.$name" 'CNAME'
                if ($null -eq $cname) { Add-Row $name "DKIM $selector CNAME" 'UNKNOWN' '' $noDns; continue }
                $expected = if ($selector -eq 'selector1') { "$($dkim.Selector1CNAME)" } else { "$($dkim.Selector2CNAME)" }
                $found = @($cname | ForEach-Object { "$($_.NameHost)".TrimEnd('.') })
                $status = if ($found.Count -and (-not $expected -or $found -contains $expected.TrimEnd('.'))) { 'OK' } else { 'WARN' }
                Add-Row $name "DKIM $selector CNAME" $status $(if ($found.Count) { $found -join ', ' } else { 'missing' }) "Publish $selector._domainkey.$name as a CNAME to $expected."
            }
        }
    }
}

Write-Host ("{0} domain(s): {1} CRITICAL, {2} WARN, {3} UNKNOWN." -f $domains.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count,
    @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object Status -eq 'UNKNOWN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Email authentication by domain</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Email authentication by accepted domain</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
