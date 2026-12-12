<#
.SYNOPSIS
    Inventories IIS sites, bindings, app pools and runtime identity on the local server.

.DESCRIPTION
    Read-only. Lists every site with its state, bindings, physical path and application pool, and
    each pool's .NET CLR version, pipeline mode and identity. Useful before patching (for example
    NemesIIS CVE-2026-142748) and for finding sites running as highly privileged accounts.

.PARAMETER OutputCsv
    Optional CSV path for the site report.

.EXAMPLE
    .\Get-IisSiteInventory.ps1 -OutputCsv .\iis-sites.csv

.NOTES
    Run in an elevated PowerShell on the IIS server. Needs the WebAdministration module (installed with IIS
    management tools). Status: syntax-checked and linted; run it on a test server first.
#>
[CmdletBinding()]
param(
    [string]$OutputCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name WebAdministration)) {
    throw 'WebAdministration module not found. Is IIS with management tools installed on this server?'
}
Import-Module WebAdministration

$pools = @{}
foreach ($pool in Get-ChildItem IIS:\AppPools) {
    $identity = if ($pool.processModel.identityType -eq 'SpecificUser') { $pool.processModel.userName } else { [string]$pool.processModel.identityType }
    $pools[$pool.Name] = [pscustomobject]@{
        Clr      = $pool.managedRuntimeVersion
        Pipeline = [string]$pool.managedPipelineMode
        Identity = $identity
    }
}

$rows = foreach ($site in Get-ChildItem IIS:\Sites) {
    $poolInfo = $pools[$site.applicationPool]
    [pscustomobject]@{
        Server       = $env:COMPUTERNAME
        Site         = $site.Name
        State        = [string]$site.State
        Bindings     = (($site.Bindings.Collection | ForEach-Object { "$($_.protocol)://$($_.bindingInformation)" }) -join '; ')
        PhysicalPath = $site.PhysicalPath
        AppPool      = $site.applicationPool
        Clr          = if ($poolInfo) { $poolInfo.Clr } else { '' }
        Pipeline     = if ($poolInfo) { $poolInfo.Pipeline } else { '' }
        PoolIdentity = if ($poolInfo) { $poolInfo.Identity } else { '' }
    }
}

$rows | Format-Table -AutoSize -Wrap
if ($OutputCsv) {
    $rows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Report written to $OutputCsv"
}
