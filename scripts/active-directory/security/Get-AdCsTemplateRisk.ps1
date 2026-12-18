<#
.SYNOPSIS
    Reviews Active Directory Certificate Services (AD CS) templates for well-known misconfigurations
    (ESC1 to ESC4 in SpecterOps' "Certified Pre-Owned" research). Read-only.

.DESCRIPTION
    Reads certificate templates and enterprise CAs from the configuration partition. Nothing is
    requested, enrolled or changed. For each template published on at least one CA it checks:
      ESC1  low-privileged principals can enroll, the enrollee supplies the subject
            (CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT), the template allows client authentication, and
            neither manager approval nor an authorized signature is required.        CRITICAL
      ESC2  same enrollment conditions, with the Any Purpose EKU or no EKU at all.  WARN
      ESC3  same enrollment conditions, with the Certificate Request Agent EKU.     CRITICAL
      ESC4  low-privileged principals can modify the template (GenericAll,
            GenericWrite, WriteDacl, WriteOwner, write to all properties).          CRITICAL
    "Low-privileged" means Everyone, Authenticated Users, Domain Users, Domain Computers or
    BUILTIN\Users. Domain Computers counts because any user can usually create a computer
    (see Get-AdMachineAccountQuota.ps1).
    CA-level issues (ESC6 EDITF_ATTRIBUTESUBJECTALTNAME2, ESC8 web enrollment relay) need the CA's
    registry and web endpoints and are not checked here; a reminder row is added.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdCsTemplateRisk.ps1 | Where-Object Status -ne 'OK'

.NOTES
    Minimum rights: Domain Users (read). Needs the ActiveDirectory module (RSAT).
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
$config = (Get-ADRootDSE @splat).configurationNamingContext
$pki = "CN=Public Key Services,CN=Services,$config"
$area = 'Security'

$authEku = @('1.3.6.1.5.5.7.3.2', '1.3.6.1.5.2.3.4', '1.3.6.1.4.1.311.20.2.2', '2.5.29.37.0')
$anyPurpose = '2.5.29.37.0'
$requestAgent = '1.3.6.1.4.1.311.20.2.1'
$enrollGuids = @('0e10c968-78fb-11d2-90d4-00c04f79dc55', 'a05b8cc2-17bc-4802-a710-e7c15ab866a2')
$empty = '00000000-0000-0000-0000-000000000000'

$cas = @(Get-ADObject -SearchBase "CN=Enrollment Services,$pki" -LDAPFilter '(objectClass=pKIEnrollmentService)' -Properties certificateTemplates, dNSHostName @splat)
$results = [System.Collections.Generic.List[object]]::new()
if ($cas.Count -eq 0) {
    $results.Add((Write-AdFinding -Area $area -Check 'AD CS' -Target '(forest)' -Status 'INFO' -Detail 'No enterprise CA found.'))
}
else {
    $published = @{}
    foreach ($ca in $cas) { foreach ($t in @(Get-AdValue $ca 'certificateTemplates')) { if ($t) { $published["$t"] = @($published["$t"]) + "$(Get-AdValue $ca 'dNSHostName')" | Where-Object { $_ } } } }

    $templates = @(Get-ADObject -SearchBase "CN=Certificate Templates,$pki" -LDAPFilter '(objectClass=pKICertificateTemplate)' -Properties name, displayName, 'msPKI-Certificate-Name-Flag', 'msPKI-Enrollment-Flag', 'msPKI-RA-Signature', pKIExtendedKeyUsage, 'msPKI-Certificate-Application-Policy', nTSecurityDescriptor @splat)
    foreach ($template in $templates) {
        $name = "$(Get-AdValue $template 'name')"
        if (-not $published.ContainsKey($name)) { continue }
        $label = "$(Get-AdValue $template 'displayName') ($name) on $(@($published[$name]) -join ', ')"
        $nameFlag = [int64](Get-AdValue $template 'msPKI-Certificate-Name-Flag')
        $enrollFlag = [int64](Get-AdValue $template 'msPKI-Enrollment-Flag')
        $raSignatures = [int](Get-AdValue $template 'msPKI-RA-Signature')
        $ekus = @(@(Get-AdValue $template 'pKIExtendedKeyUsage') + @(Get-AdValue $template 'msPKI-Certificate-Application-Policy') | Where-Object { $_ } | ForEach-Object { "$_" } | Sort-Object -Unique)
        $rules = @(ConvertTo-AdAccessRule -Descriptor (Get-AdValue $template 'nTSecurityDescriptor'))

        $lowEnroll = @($rules | Where-Object {
                $_.Type -eq 'Allow' -and (Test-AdBroadSid $_.Sid) -and (
                    ($_.Rights -match 'GenericAll') -or
                    ($_.Rights -match 'ExtendedRight' -and ($_.ObjectType -eq $empty -or $enrollGuids -contains $_.ObjectType)))
            } | ForEach-Object { $_.Principal } | Sort-Object -Unique)
        $noApproval = -not ($enrollFlag -band 0x2)
        $noSignature = $raSignatures -eq 0
        $openEnroll = $lowEnroll.Count -gt 0 -and $noApproval -and $noSignature
        $who = $lowEnroll -join ', '

        if ($openEnroll -and ($nameFlag -band 0x1) -and ($ekus.Count -eq 0 -or @($ekus | Where-Object { $authEku -contains $_ }).Count -gt 0)) {
            $results.Add((Write-AdFinding -Area $area -Check 'ESC1 enrollee supplies subject + client auth' -Target $label -Status 'CRITICAL' -Detail "Enroll: $who" -Fix 'Untick "Supply in the request", or require CA manager approval, or limit enrollment to a small group. Review certificates already issued from this template.'))
        }
        if ($openEnroll -and ($ekus.Count -eq 0 -or $ekus -contains $anyPurpose)) {
            $results.Add((Write-AdFinding -Area $area -Check 'ESC2 any purpose or no EKU' -Target $label -Status 'WARN' -Detail "Enroll: $who; EKU: $(if ($ekus.Count) { $ekus -join ', ' } else { 'none' })" -Fix 'Give the template specific EKUs and restrict enrollment.'))
        }
        if ($openEnroll -and $ekus -contains $requestAgent) {
            $results.Add((Write-AdFinding -Area $area -Check 'ESC3 certificate request agent' -Target $label -Status 'CRITICAL' -Detail "Enroll: $who" -Fix 'Restrict enrollment agent templates to named admins and configure enrollment agent restrictions on the CA.'))
        }
        foreach ($rule in $rules) {
            $rights = @(Get-AdRiskyRight -Rule $rule)
            if ($rights.Count -gt 0 -and (Test-AdBroadSid $rule.Sid)) {
                $results.Add((Write-AdFinding -Area $area -Check 'ESC4 template write access' -Target $label -Status 'CRITICAL' -Detail "$($rule.Principal): $($rights -join ', ')" -Fix 'Remove write rights on the template for broad groups; only PKI admins should edit templates.'))
            }
        }
    }
    $results.Add((Write-AdFinding -Area $area -Check 'CA-level checks (ESC6, ESC8)' -Target (($cas | ForEach-Object { "$(Get-AdValue $_ 'dNSHostName')" }) -join ', ') -Status 'INFO' -Detail 'Not checked by this script.' -Fix 'On each CA: certutil -getreg policy\EditFlags (EDITF_ATTRIBUTESUBJECTALTNAME2 must be off) and require HTTPS with EPA, or remove, web enrollment.'))
    if (@($results | Where-Object { $_.Status -in 'CRITICAL', 'WARN' }).Count -eq 0) {
        $results.Insert(0, (Write-AdFinding -Area $area -Check 'Published templates' -Target '(forest)' -Status 'OK' -Detail "$($published.Count) published template(s); no ESC1-ESC4 pattern found."))
    }
}

Export-AdReport -InputObject $results -Title 'AD CS template risk' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
