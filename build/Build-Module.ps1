<#
.SYNOPSIS
    Builds the CloudekSysadminToolkit module folder for the PowerShell Gallery.

.DESCRIPTION
    Copies the module files, the scripts folder and the licence into out/CloudekSysadminToolkit, then checks the
    manifest. With -Version, the manifest version must match (the release workflow passes the tag without "v").
    Changes nothing outside the out folder.

.EXAMPLE
    ./build/Build-Module.ps1 -Version 0.1.0
#>
[CmdletBinding()]
param(
    [ValidatePattern('^\d+\.\d+\.\d+$')]
    [string]$Version
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = Split-Path -Parent $PSScriptRoot
$out = Join-Path $repo 'out/CloudekSysadminToolkit'
if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out -Recurse -Force }
New-Item -ItemType Directory -Path $out | Out-Null

Copy-Item -Path (Join-Path $repo 'module/*') -Destination $out
Copy-Item -Path (Join-Path $repo 'LICENSE') -Destination $out
Copy-Item -Path (Join-Path $repo 'scripts') -Destination (Join-Path $out 'Scripts') -Recurse
# Reports a script writes next to itself are ignored in git; never ship one by accident.
Get-ChildItem -LiteralPath (Join-Path $out 'Scripts') -Recurse -Include '*.html', '*.csv', '*.json' | Remove-Item -Force

$manifest = Test-ModuleManifest -Path (Join-Path $out 'CloudekSysadminToolkit.psd1')
if ($Version -and $manifest.Version.ToString() -ne $Version) {
    throw "Manifest version $($manifest.Version) does not match release version $Version. Update module/CloudekSysadminToolkit.psd1."
}
$count = @(Get-ChildItem -LiteralPath (Join-Path $out 'Scripts') -Recurse -Filter '*.ps1').Count
Write-Output "Built $out (version $($manifest.Version), $count scripts)."
