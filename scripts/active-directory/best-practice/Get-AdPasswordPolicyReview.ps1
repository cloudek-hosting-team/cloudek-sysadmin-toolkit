<#
.SYNOPSIS
    Reviews the default domain password and lockout policy and every fine-grained password policy.

.DESCRIPTION
    Read-only. Checks per policy:
      MinPasswordLength       below 8 CRITICAL, below 14 WARN (14 is the Microsoft security
                              baseline value)
      ComplexityEnabled       off is WARN when the minimum length is below 14
      LockoutThreshold        0 (never lock) WARN; 1-4 INFO (likely to lock out users by accident)
      ReversibleEncryption    on is CRITICAL
      PasswordHistoryCount    below 24 INFO
      MaxPasswordAge          reported as INFO (current Microsoft guidance does not require
                              periodic expiry when passwords are long and MFA is used)
    Fine-grained policies (PSOs) that apply to nobody are WARN; their precedence and targets are listed.

.PARAMETER Server
    Domain controller or domain to query.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Get-AdPasswordPolicyReview.ps1

.NOTES
    Minimum rights: Domain Users for the default policy; reading PSOs needs Domain Admins or a
    delegated read on the Password Settings Container (otherwise reported as UNKNOWN).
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
$area = 'Best practice'

function Test-Policy($Policy, [string]$Name) {
    $length = [int](Get-AdValue $Policy 'MinPasswordLength')
    $status = if ($length -lt 8) { 'CRITICAL' } elseif ($length -lt 14) { 'WARN' } else { 'OK' }
    Write-AdFinding -Area $area -Check 'Minimum password length' -Target $Name -Status $status -Detail "$length" -Fix $(if ($status -ne 'OK') { 'Raise to 14 or more; use passphrases.' } else { '' })

    $complex = [bool](Get-AdValue $Policy 'ComplexityEnabled')
    Write-AdFinding -Area $area -Check 'Complexity' -Target $Name -Status $(if (-not $complex -and $length -lt 14) { 'WARN' } else { 'OK' }) -Detail "Enabled=$complex" -Fix $(if (-not $complex -and $length -lt 14) { 'Turn on complexity or raise the minimum length to 14+.' } else { '' })

    $threshold = [int](Get-AdValue $Policy 'LockoutThreshold')
    $status = if ($threshold -eq 0) { 'WARN' } elseif ($threshold -lt 5) { 'INFO' } else { 'OK' }
    Write-AdFinding -Area $area -Check 'Lockout threshold' -Target $Name -Status $status -Detail "$threshold" -Fix $(switch ($status) { 'WARN' { 'Set a threshold (the Microsoft baseline uses 10) to slow password guessing.' } 'INFO' { 'A very low threshold causes accidental lockouts; 10 is common.' } default { '' } })

    $reversible = [bool](Get-AdValue $Policy 'ReversibleEncryptionEnabled')
    Write-AdFinding -Area $area -Check 'Reversible encryption' -Target $Name -Status $(if ($reversible) { 'CRITICAL' } else { 'OK' }) -Detail "Enabled=$reversible" -Fix $(if ($reversible) { 'Turn it off and reset affected passwords.' } else { '' })

    $history = [int](Get-AdValue $Policy 'PasswordHistoryCount')
    Write-AdFinding -Area $area -Check 'Password history' -Target $Name -Status $(if ($history -lt 24) { 'INFO' } else { 'OK' }) -Detail "$history"
    Write-AdFinding -Area $area -Check 'Maximum password age' -Target $Name -Status 'INFO' -Detail "$(Get-AdValue $Policy 'MaxPasswordAge')"
}

$results = [System.Collections.Generic.List[object]]::new()
foreach ($row in (Test-Policy (Get-ADDefaultDomainPasswordPolicy @splat) 'Default domain policy')) { $results.Add($row) }

try {
    foreach ($pso in @(Get-ADFineGrainedPasswordPolicy -Filter * -Properties AppliesTo, Precedence @splat)) {
        $label = "PSO $($pso.Name) (precedence $(Get-AdValue $pso 'Precedence'))"
        $targets = @(Get-AdValue $pso 'AppliesTo')
        $results.Add((Write-AdFinding -Area $area -Check 'PSO applies to' -Target $label -Status $(if ($targets.Count -eq 0) { 'WARN' } else { 'INFO' }) -Detail $(if ($targets.Count) { ($targets | ForEach-Object { ($_ -split ',')[0] -replace '^CN=' }) -join ', ' } else { 'nobody' }) -Fix $(if ($targets.Count -eq 0) { 'Link the PSO to a global security group or delete it.' } else { '' })))
        foreach ($row in (Test-Policy $pso $label)) { $results.Add($row) }
    }
}
catch { $results.Add((Write-AdFinding -Area $area -Check 'Fine-grained password policies' -Target '(domain)' -Status 'UNKNOWN' -Detail $_.Exception.Message)) }

Export-AdReport -InputObject $results -Title 'Password and lockout policy' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
