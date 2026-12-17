<#
.SYNOPSIS
    Searches SYSVOL for Group Policy Preferences files that still contain a cpassword, and
    optionally for logon scripts with passwords in them. Never prints the secret.

.DESCRIPTION
    Read-only. Before MS14-025 (CVE-2014-1812) Group Policy Preferences could store passwords
    in SYSVOL encrypted with a key Microsoft published, so any domain user can decrypt them. The
    update stopped new ones being created but did not remove existing files.
    The script reads Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, Drives.xml and
    Printers.xml under \\<domain>\SYSVOL\<domain>\Policies and reports each file with a non-empty
    cpassword attribute as CRITICAL, with the GPO name. With -IncludeScripts it also flags .bat,
    .cmd, .ps1, .vbs and .kix files under SYSVOL that contain "password=" style text or
    "net use ... /user:" (WARN). Only the file path and line number are shown.

.PARAMETER Path
    Folder to search. Default: \\<domain>\SYSVOL\<domain>.

.PARAMETER IncludeScripts
    Also scan scripts for passwords.

.PARAMETER Server
    Domain controller or domain to query for the domain name and GPO names.

.PARAMETER HtmlReport
    Optional path for an HTML report.

.PARAMETER CsvPath
    Optional path for a CSV export.

.EXAMPLE
    .\Find-AdGppPasswords.ps1 -IncludeScripts

.NOTES
    Minimum rights: Domain Users (SYSVOL is readable by every authenticated user, which is exactly
    why these files are dangerous).
    Fix: remove the password from the preference item (or delete the item), use Windows LAPS for
    local admin passwords, and change every password that was stored.
    Status: parsed, linted and behaviour-tested with stubbed cmdlets; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [string]$Path,
    [switch]$IncludeScripts,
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
if (-not $Path) { $Path = "\\$($domain.DNSRoot)\SYSVOL\$($domain.DNSRoot)" }
$area = 'Security'

$gpoNames = @{}
try {
    foreach ($gpo in @(Get-ADObject -SearchBase "CN=Policies,CN=System,$($domain.DistinguishedName)" -SearchScope OneLevel -LDAPFilter '(objectClass=groupPolicyContainer)' -Properties displayName @splat)) {
        $gpoNames[$gpo.Name.ToUpperInvariant()] = "$(Get-AdValue $gpo 'displayName')"
    }
}
catch { Write-Verbose 'GPO names not readable.' }

$results = [System.Collections.Generic.List[object]]::new()
$gppFiles = @(Get-ChildItem -LiteralPath $Path -Recurse -File -Include 'Groups.xml', 'Services.xml', 'ScheduledTasks.xml', 'DataSources.xml', 'Drives.xml', 'Printers.xml' -ErrorAction SilentlyContinue)
foreach ($file in $gppFiles) {
    $hits = @(Select-String -LiteralPath $file.FullName -Pattern 'cpassword="[^"]+"' -AllMatches)
    if ($hits.Count -eq 0) { continue }
    $gpoName = if ($file.FullName -match '(?<guid>\{[0-9A-Fa-f\-]{36}\})') { $guid = $Matches['guid'].ToUpperInvariant(); if ($gpoNames.ContainsKey($guid)) { "$($gpoNames[$guid]) $guid" } else { $guid } } else { '' }
    $results.Add((Write-AdFinding -Area $area -Check 'GPP cpassword' -Target $file.FullName -Status 'CRITICAL' -Detail ("GPO {0}; {1} password(s) on line(s) {2}" -f $gpoName, $hits.Count, (($hits | ForEach-Object { $_.LineNumber }) -join ', ')) -Fix 'Remove the password from the preference item, change the password everywhere it was used, and use Windows LAPS for local admin accounts.'))
}

if ($IncludeScripts) {
    $pattern = '(?i)(\b(password|passwd|pwd)\b\s*[=:]\s*\S+)|(net\s+use\s+.*/user:)'
    foreach ($file in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Include '*.bat', '*.cmd', '*.ps1', '*.vbs', '*.kix' -ErrorAction SilentlyContinue)) {
        $hits = @(Select-String -LiteralPath $file.FullName -Pattern $pattern)
        if ($hits.Count -gt 0) {
            $results.Add((Write-AdFinding -Area $area -Check 'Possible password in script' -Target $file.FullName -Status 'WARN' -Detail ("line(s) {0}" -f (($hits | Select-Object -First 10 | ForEach-Object { $_.LineNumber }) -join ', ')) -Fix 'Open the file and check; move secrets out of SYSVOL (gMSA, LAPS or a vault) and change exposed passwords.'))
        }
    }
}

if ($results.Count -eq 0) { $results.Add((Write-AdFinding -Area $area -Check 'GPP cpassword' -Target $Path -Status 'OK' -Detail "Searched $($gppFiles.Count) preference file(s); none contain a password.")) }

Export-AdReport -InputObject $results -Title 'Passwords in SYSVOL' -HtmlReport $HtmlReport -CsvPath $CsvPath
$results
