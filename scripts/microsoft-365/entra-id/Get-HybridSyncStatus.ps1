<#
.SYNOPSIS
    Checks that directory synchronisation from on-premises Active Directory is running, and lists users
    and groups that fail to sync with the reason.

.DESCRIPTION
    Read-only. When Entra Connect (or Cloud Sync) stops, new starters get no account and leavers keep
    access, often for days before anyone notices. The script reads:

      the tenant    whether sync is on and when the last sync cycle finished
      objects       users and groups with on-premises provisioning errors (for example a duplicate
                    proxy address or UPN), with the attribute and value causing the error

    Verdicts:
      CRITICAL  no sync for -CriticalHours
      WARN      no sync for -WarnHours; an object fails to sync
      OK        sync ran recently, or the tenant is cloud-only

.PARAMETER WarnHours
    Hours since the last sync before WARN. Default 2 (the normal cycle is 30 minutes).

.PARAMETER CriticalHours
    Hours since the last sync before CRITICAL. Default 24.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-HybridSyncStatus.ps1

.EXAMPLE
    .\Get-HybridSyncStatus.ps1 -WarnHours 1 | Where-Object Status -ne 'OK'

.NOTES
    Modules: Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Users, Microsoft.Graph.Groups.
    Delegated scopes: Organization.Read.All, User.Read.All, Group.Read.All.
    Role: Global Reader or Hybrid Identity Administrator.
    Verified against the installed Graph SDK model: organization.onPremisesSyncEnabled and
    onPremisesLastSyncDateTime; user and group onPremisesProvisioningErrors (category,
    propertyCausingError, value, occurredDateTime). Errors are read client-side from every user and
    group, which is slow in very large tenants. Entra Connect Health shows more detail (needs P1).
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 168)]
    [int]$WarnHours = 2,

    [ValidateRange(1, 720)]
    [int]$CriticalHours = 24,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Identity.DirectoryManagement', 'Microsoft.Graph.Users', 'Microsoft.Graph.Groups') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'Organization.Read.All', 'User.Read.All', 'Group.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$rows = [System.Collections.Generic.List[object]]::new()
$org = Get-MgOrganization -Property 'Id', 'DisplayName', 'OnPremisesSyncEnabled', 'OnPremisesLastSyncDateTime' | Select-Object -First 1

if (-not $org.OnPremisesSyncEnabled) {
    $rows.Add([pscustomobject]@{ Status = 'OK'; Object = 'Tenant'; Type = 'tenant'; Finding = 'Directory sync is not enabled (cloud-only tenant).'; Detail = ''; Hint = '' })
} else {
    $last = $org.OnPremisesLastSyncDateTime
    $hours = if ($last) { [math]::Round(((Get-Date).ToUniversalTime() - $last.ToUniversalTime()).TotalHours, 1) } else { [double]::PositiveInfinity }
    $status = if ($hours -ge $CriticalHours) { 'CRITICAL' } elseif ($hours -ge $WarnHours) { 'WARN' } else { 'OK' }
    $finding = if ($last) { "Last sync $hours hour(s) ago ($($last.ToString('u')))" } else { 'Sync is enabled but no sync time is recorded.' }
    $hint = if ($status -eq 'OK') { '' } else { 'Check the Entra Connect server: is the ADSync service running, and what does Synchronization Service Manager show? For Cloud Sync, check the agent status in the Entra admin centre.' }
    $rows.Add([pscustomobject]@{ Status = $status; Object = 'Tenant'; Type = 'tenant'; Finding = $finding; Detail = ''; Hint = $hint })
}

$objects = @(
    Get-MgUser -All -Property 'Id', 'UserPrincipalName', 'OnPremisesSyncEnabled', 'OnPremisesProvisioningErrors' | ForEach-Object { [pscustomobject]@{ Name = $_.UserPrincipalName; Type = 'user'; Errors = $_.OnPremisesProvisioningErrors } }
    Get-MgGroup -All -Property 'Id', 'DisplayName', 'OnPremisesSyncEnabled', 'OnPremisesProvisioningErrors' | ForEach-Object { [pscustomobject]@{ Name = $_.DisplayName; Type = 'group'; Errors = $_.OnPremisesProvisioningErrors } }
)
foreach ($object in $objects) {
    foreach ($syncError in @($object.Errors | Where-Object { $_ })) {
        $rows.Add([pscustomobject]@{
                Status  = 'WARN'
                Object  = $object.Name
                Type    = $object.Type
                Finding = "$($syncError.Category) on $($syncError.PropertyCausingError)"
                Detail  = "Value '$($syncError.Value)' since $($syncError.OccurredDateTime)"
                Hint    = 'Another object already uses this value: find it (Get-EXORecipient or Get-MgUser) and fix the duplicate in on-premises AD.'
            })
    }
}

Write-Host ("Sync: {0}. Objects with sync errors: {1}." -f $rows[0].Finding, ($rows.Count - 1))

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath" }
if ($HtmlReport) {
    $head = '<title>Directory sync status</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Directory sync status</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
