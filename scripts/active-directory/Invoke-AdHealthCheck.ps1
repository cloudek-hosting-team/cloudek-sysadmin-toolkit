<#
.SYNOPSIS
    Runs a chosen set of the Active Directory checks in this toolkit and builds one HTML report.

.DESCRIPTION
    Read-only. Finds the scripts in the chosen area folders (health, security, best-practice,
    inventory, troubleshooting, upgrade, recovery), runs each one, and collects every row it
    returns with the script name added. One failing script does not stop the run: its error is
    shown in its section of the report.
    Skipped automatically:
      - scripts with mandatory parameters (for example Get-AdUserDiagnostics.ps1 -Identity), which
        need input from you;
      - scripts that can change something (SupportsShouldProcess, for example
        Restore-AdDeletedObject.ps1). This orchestrator never changes the directory.
    The HTML report starts with a summary of CRITICAL / WARN / UNKNOWN / INFO / OK counts and
    lists each script as a section, worst findings first.

.PARAMETER Area
    Areas to run. Default: Health, Security, BestPractice.
    Values: Health, Security, BestPractice, Inventory, Troubleshooting, Upgrade, Recovery, All.

.PARAMETER Include
    Only run scripts whose name matches one of these wildcards (for example 'Get-AdKrbtgt*').

.PARAMETER Exclude
    Skip scripts whose name matches one of these wildcards (for example slow event log checks).

.PARAMETER Server
    Domain controller or domain passed to every script that accepts -Server.

.PARAMETER HtmlReport
    Path of the combined HTML report. Default: AdHealthCheck_<date-time>.html in the current folder.

.PARAMETER CsvPath
    Optional path for one CSV with every row; columns are the union of all scripts' columns,
    with Script first.

.PARAMETER ListOnly
    Only list the scripts that would run, and why others are skipped.

.EXAMPLE
    .\Invoke-AdHealthCheck.ps1
    Runs the health, security and best-practice checks and writes AdHealthCheck_<date>.html.

.EXAMPLE
    .\Invoke-AdHealthCheck.ps1 -Area All -Exclude '*EventErrors*', '*LogonFailure*' -HtmlReport .\ad-report.html

.EXAMPLE
    .\Invoke-AdHealthCheck.ps1 -Area Security -ListOnly

.NOTES
    Minimum rights: Domain Users covers most directory checks. DC-level checks (services, registry,
    event logs, SYSVOL state) need local administrator rights on the DCs and report UNKNOWN
    without them; UNKNOWN never means safe.
    The report names servers and accounts: keep it private.
    Status: parsed, linted and behaviour-tested with stubbed scripts; not yet run against a live directory.
#>
[CmdletBinding()]
param(
    [ValidateSet('Health', 'Security', 'BestPractice', 'Inventory', 'Troubleshooting', 'Upgrade', 'Recovery', 'All')]
    [string[]]$Area = @('Health', 'Security', 'BestPractice'),
    [string[]]$Include,
    [string[]]$Exclude,
    [string]$Server,
    [string]$HtmlReport = (Join-Path (Get-Location).Path ("AdHealthCheck_{0}.html" -f (Get-Date -Format 'yyyyMMdd-HHmm'))),
    [string]$CsvPath,
    [switch]$ListOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/common/AdToolkit.Common.ps1"

$folders = [ordered]@{ Health = 'health'; Security = 'security'; BestPractice = 'best-practice'; Inventory = 'inventory'; Troubleshooting = 'troubleshooting'; Upgrade = 'upgrade'; Recovery = 'recovery' }
$chosen = if ($Area -contains 'All') { @($folders.Keys) } else { $Area }

$plan = [System.Collections.Generic.List[object]]::new()
foreach ($name in $chosen) {
    $folder = Join-Path $PSScriptRoot $folders[$name]
    foreach ($file in @(Get-ChildItem -LiteralPath $folder -Filter '*.ps1' -File | Sort-Object Name)) {
        $scriptName = $file.BaseName
        $reason = ''
        if ($Include -and -not @($Include | Where-Object { $scriptName -like $_ }).Count) { continue }
        if ($Exclude -and @($Exclude | Where-Object { $scriptName -like $_ }).Count) { $reason = 'excluded' }
        else {
            $command = Get-Command -Name $file.FullName
            $mandatory = @($command.Parameters.Values | Where-Object { @($_.Attributes | Where-Object { $_ -is [System.Management.Automation.ParameterAttribute] -and $_.Mandatory }).Count -gt 0 })
            if ($mandatory.Count -gt 0) { $reason = "needs -$(($mandatory | ForEach-Object { $_.Name }) -join ', -')" }
            elseif ($command.Parameters.ContainsKey('WhatIf')) { $reason = 'can change the directory (run it yourself)' }
        }
        $plan.Add([pscustomobject]@{ Area = $name; Script = $scriptName; Path = $file.FullName; Run = -not $reason; Skipped = $reason })
    }
}

if ($ListOnly) { return $plan | Select-Object Area, Script, Run, Skipped }

$sections = [System.Collections.Generic.List[object]]::new()
$allRows = [System.Collections.Generic.List[object]]::new()
$toRun = @($plan | Where-Object { $_.Run })
$index = 0
foreach ($item in $toRun) {
    $index++
    Write-Progress -Activity 'AD health check' -Status $item.Script -PercentComplete ([int](($index / [math]::Max($toRun.Count, 1)) * 100))
    $arguments = @{}
    if ($Server -and (Get-Command -Name $item.Path).Parameters.ContainsKey('Server')) { $arguments.Server = $Server }
    $started = Get-Date
    try {
        $rows = @(& $item.Path @arguments | Where-Object { $null -ne $_ })
        foreach ($row in $rows) {
            $row | Add-Member -NotePropertyName Script -NotePropertyValue $item.Script -Force
            $allRows.Add($row)
        }
        $sections.Add(@{ Title = "$($item.Area): $($item.Script) ($([int]((Get-Date) - $started).TotalSeconds)s)"; Rows = $rows })
    }
    catch {
        Write-Warning "$($item.Script) failed: $($_.Exception.Message)"
        $failure = Write-AdFinding -Area $item.Area -Check 'Script failed' -Target $item.Script -Status 'UNKNOWN' -Detail $_.Exception.Message -Fix 'Run the script on its own to see the full error (rights, RSAT module, network).'
        $failure | Add-Member -NotePropertyName Script -NotePropertyValue $item.Script -Force
        $allRows.Add($failure)
        $sections.Add(@{ Title = "$($item.Area): $($item.Script)"; Rows = @(); Error = $_.Exception.Message })
    }
}
Write-Progress -Activity 'AD health check' -Completed

$skipped = @($plan | Where-Object { -not $_.Run } | ForEach-Object { [pscustomobject]@{ Script = $_.Script; Area = $_.Area; Reason = $_.Skipped } })
if ($skipped.Count) { $sections.Add(@{ Title = 'Scripts not run'; Rows = $skipped }) }

$html = ConvertTo-AdHtmlReport -Title 'Active Directory health check' -Section $sections -Subtitle ("| areas: {0} | {1} script(s) run" -f ($chosen -join ', '), $toRun.Count)
Set-Content -LiteralPath $HtmlReport -Value $html -Encoding UTF8
Write-Verbose "HTML report written to $HtmlReport"
if ($CsvPath) {
    $columns = [System.Collections.Generic.List[string]]::new()
    $columns.Add('Script')
    foreach ($row in $allRows) { foreach ($property in $row.PSObject.Properties) { if (-not $columns.Contains($property.Name)) { $columns.Add($property.Name) } } }
    $allRows | Select-Object -Property @($columns) | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8
}

$allRows
