<#
.SYNOPSIS
    Exports the local security policy (password, lockout, audit, user rights and security options) and checks it against recommended values or a saved baseline to find drift.

.DESCRIPTION
    Read-only for the server. Runs "secedit /export /areas SECURITYPOLICY USER_RIGHTS" into a temporary file on the
    target, parses it, deletes the temporary file and then:
      - without -BaselinePath: checks a short list of high-value settings against common hardening guidance
        (password length and complexity, lockout, Guest account, anonymous SID lookup, reversible encryption,
        LAN Manager authentication level, LM hash storage, UAC, anonymous enumeration)
      - with -BaselinePath: compares every setting with a baseline you saved earlier from a known-good server
        and lists what was added, removed or changed (drift)
    Use -SaveBaselinePath to write the current settings to a JSON file you can keep as the baseline. That writes only
    the JSON file you name; nothing on the server is changed.
    Verdicts: CRITICAL for settings that expose credentials (reversible encryption, LM hashes, LmCompatibilityLevel
    below 3, UAC off); WARN for other deviations and for any drift; OK when it matches.

.PARAMETER ComputerName
    Servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER BaselinePath
    JSON file saved earlier with -SaveBaselinePath. Every server is compared with it.

.PARAMETER SaveBaselinePath
    Write the settings of the first server in -ComputerName to this JSON file.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Compare-SecurityBaseline.ps1

    Checks this server against the built-in recommendations.

.EXAMPLE
    .\Compare-SecurityBaseline.ps1 -ComputerName GOLD-WEB01 -SaveBaselinePath .\web-baseline.json
    .\Compare-SecurityBaseline.ps1 -ComputerName WEB01, WEB02, WEB03 -BaselinePath .\web-baseline.json | Where-Object Status -ne 'OK'

    Saves a baseline from a known-good server, then finds drift on the others.

.NOTES
    Rights: local administrator (secedit /export needs elevation).
    The recommended values are a short, common subset of Microsoft security baseline and CIS guidance, not the full
    baselines; registry paths are as secedit writes them under [Registry Values] (MACHINE\...). They were not
    re-verified on Microsoft Learn for this release (unverified). On domain members, Group Policy may override local
    settings at the next refresh; secedit shows the effective local database. For the full Microsoft baselines use
    the Security Compliance Toolkit (Policy Analyzer).
    The exported file can include account names in user rights; the baseline JSON is not secret but do not publish it.
    Tested: parsed and linted on macOS and tested with stubbed data. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string]$BaselinePath,
    [string]$SaveBaselinePath,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    $file = Join-Path $env:TEMP ("secpol-{0}.inf" -f [guid]::NewGuid())
    try {
        $null = & secedit.exe /export /cfg $file /areas SECURITYPOLICY USER_RIGHTS /quiet
        if (-not (Test-Path -LiteralPath $file)) { throw 'secedit did not produce an export (run elevated).' }
        $section = ''
        foreach ($line in (Get-Content -LiteralPath $file)) {
            if ($line -match '^\s*\[(.+)\]\s*$') { $section = $Matches[1]; continue }
            if ($section -in 'Unicode', 'Version' -or $line -notmatch '=') { continue }
            $key, $value = $line -split '=', 2
            [pscustomobject]@{ Section = $section; Key = $key.Trim(); Value = $value.Trim().Trim('"') }
        }
    } finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
}

# Section, key, test, severity, fix. Registry Values are "type,value": the test receives the value part.
$recommended = @(
    @{ S = 'System Access'; K = 'MinimumPasswordLength'; T = { param($v) [int]$v -ge 14 }; Sev = 'WARN'; Want = '14 or more'; Fix = 'Set minimum password length to at least 14 (domain accounts follow the domain policy).' }
    @{ S = 'System Access'; K = 'PasswordComplexity'; T = { param($v) [int]$v -eq 1 }; Sev = 'WARN'; Want = '1'; Fix = 'Enable password complexity.' }
    @{ S = 'System Access'; K = 'LockoutBadCount'; T = { param($v) [int]$v -ge 1 -and [int]$v -le 10 }; Sev = 'WARN'; Want = '1-10'; Fix = '0 means accounts never lock: allows unlimited password guessing against local accounts.' }
    @{ S = 'System Access'; K = 'ClearTextPassword'; T = { param($v) [int]$v -eq 0 }; Sev = 'CRITICAL'; Want = '0'; Fix = 'Reversible encryption stores passwords in a recoverable form. Disable it.' }
    @{ S = 'System Access'; K = 'EnableGuestAccount'; T = { param($v) [int]$v -eq 0 }; Sev = 'WARN'; Want = '0'; Fix = 'Disable the Guest account.' }
    @{ S = 'System Access'; K = 'LSAAnonymousNameLookup'; T = { param($v) [int]$v -eq 0 }; Sev = 'WARN'; Want = '0'; Fix = 'Disable anonymous SID/name translation.' }
    @{ S = 'Registry Values'; K = 'MACHINE\System\CurrentControlSet\Control\Lsa\LmCompatibilityLevel'; T = { param($v) [int]$v -ge 5 }; Sev = 'WARN'; Crit = { param($v) [int]$v -lt 3 }; Want = '5'; Fix = 'Send NTLMv2 only and refuse LM and NTLM (level 5) after checking old clients.' }
    @{ S = 'Registry Values'; K = 'MACHINE\System\CurrentControlSet\Control\Lsa\NoLMHash'; T = { param($v) [int]$v -eq 1 }; Sev = 'CRITICAL'; Want = '1'; Fix = 'Do not store LAN Manager hashes (NoLMHash = 1).' }
    @{ S = 'Registry Values'; K = 'MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymousSAM'; T = { param($v) [int]$v -eq 1 }; Sev = 'WARN'; Want = '1'; Fix = 'Do not allow anonymous enumeration of SAM accounts.' }
    @{ S = 'Registry Values'; K = 'MACHINE\System\CurrentControlSet\Control\Lsa\RestrictAnonymous'; T = { param($v) [int]$v -ge 1 }; Sev = 'WARN'; Want = '1'; Fix = 'Do not allow anonymous enumeration of SAM accounts and shares.' }
    @{ S = 'Registry Values'; K = 'MACHINE\Software\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA'; T = { param($v) [int]$v -eq 1 }; Sev = 'CRITICAL'; Want = '1'; Fix = 'User Account Control is off: every admin process runs fully elevated. Turn UAC on.' }
)

function Get-SettingValue {
    param($Rows, [string]$Section, [string]$Key)
    $row = $Rows | Where-Object { $_.Section -eq $Section -and $_.Key -eq $Key } | Select-Object -First 1
    if (-not $row) { return $null }
    if ($Section -eq 'Registry Values') { return ($row.Value -split ',', 2)[-1] }
    $row.Value
}

$baseline = $null
if ($BaselinePath) { $baseline = @(Get-Content -LiteralPath $BaselinePath -Raw | ConvertFrom-Json) }

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $rows = @(if ($isLocal) { & $probe } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ErrorAction Stop | Select-Object Section, Key, Value })
    } catch {
        [pscustomobject]@{ Computer = $computer; Section = ''; Setting = 'Reachable'; Current = $_.Exception.Message; Expected = ''; Status = 'UNKNOWN'; Fix = 'Run elevated; check WinRM.' }
        continue
    }
    if ($SaveBaselinePath -and $computer -eq $ComputerName[0]) {
        $rows | ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $SaveBaselinePath -Encoding UTF8
        Write-Verbose "Baseline with $($rows.Count) settings saved to $SaveBaselinePath"
    }

    if ($baseline) {
        $current = @{}; foreach ($r in $rows) { $current["$($r.Section)|$($r.Key)"] = $r.Value }
        $wanted = @{}; foreach ($b in $baseline) { $wanted["$($b.Section)|$($b.Key)"] = [string]$b.Value }
        foreach ($k in (@($current.Keys) + @($wanted.Keys) | Sort-Object -Unique)) {
            $section, $setting = $k -split '\|', 2
            $have = $current[$k]; $want = $wanted[$k]
            if ($have -eq $want) { continue }
            $kind = if ($null -eq $want) { 'added since baseline' } elseif ($null -eq $have) { 'missing compared with baseline' } else { 'changed' }
            [pscustomobject]@{ Computer = $computer; Section = $section; Setting = $setting; Current = $have; Expected = $want; Status = 'WARN'; Fix = "Drift: $kind. Confirm the change was intended or restore it through Group Policy." }
        }
        [pscustomobject]@{ Computer = $computer; Section = ''; Setting = 'Baseline comparison'; Current = "$($rows.Count) settings"; Expected = "$($baseline.Count) settings"; Status = 'OK'; Fix = 'Rows above (if any) are the differences.' }
    } else {
        foreach ($rec in $recommended) {
            $value = Get-SettingValue -Rows $rows -Section $rec.S -Key $rec.K
            $status = 'OK'; $fix = ''
            if ($null -eq $value -or $value -eq '') {
                $status = 'WARN'; $value = 'not set'; $fix = "Not defined; Windows default applies. Recommended: $($rec.Want). $($rec.Fix)"
            } elseif (-not (& $rec.T $value)) {
                $status = $rec.Sev
                if ($rec.ContainsKey('Crit') -and (& $rec.Crit $value)) { $status = 'CRITICAL' }
                $fix = $rec.Fix
            }
            [pscustomobject]@{ Computer = $computer; Section = $rec.S; Setting = ($rec.K -split '\\')[-1]; Current = $value; Expected = $rec.Want; Status = $status; Fix = $fix }
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'Security policy baseline' -PreContent "<h1>Local security policy check</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
