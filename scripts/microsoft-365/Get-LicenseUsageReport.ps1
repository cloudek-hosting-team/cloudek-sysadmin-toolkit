<#
.SYNOPSIS
    Shows purchased, assigned and unused Microsoft 365 licences per SKU.

.DESCRIPTION
    Read-only. Uses Microsoft Graph subscribed SKUs to list how many licences you own, how many are
    assigned and how many are free. Spots wasted spend. No user data is listed.

.PARAMETER OutputCsv
    Optional CSV path.

.EXAMPLE
    .\Get-LicenseUsageReport.ps1 -OutputCsv .\licences.csv

.NOTES
    Needs Microsoft.Graph.Identity.DirectoryManagement and delegated permission Organization.Read.All
    (or LicenseAssignment.Read.All). Status: syntax-checked and linted; run it on a test tenant first.
#>
[CmdletBinding()]
param(
    [string]$OutputCsv
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not (Get-Module -ListAvailable -Name Microsoft.Graph.Identity.DirectoryManagement)) {
    throw 'Install the module first: Install-Module Microsoft.Graph.Identity.DirectoryManagement -Scope CurrentUser'
}
Import-Module Microsoft.Graph.Identity.DirectoryManagement
Connect-MgGraph -Scopes 'Organization.Read.All' -NoWelcome | Out-Null

$rows = Get-MgSubscribedSku -All | ForEach-Object {
    $total = [int]$_.PrepaidUnits.Enabled
    $used = [int]$_.ConsumedUnits
    [pscustomobject]@{
        Sku        = $_.SkuPartNumber
        Purchased  = $total
        Assigned   = $used
        Unused     = $total - $used
        Suspended  = [int]$_.PrepaidUnits.Suspended
        Warning    = [int]$_.PrepaidUnits.Warning
        CapabilityStatus = $_.CapabilityStatus
    }
}

$rows | Sort-Object Unused -Descending | Format-Table -AutoSize
if ($OutputCsv) {
    $rows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8
    Write-Host "Report written to $OutputCsv"
}
Disconnect-MgGraph | Out-Null
