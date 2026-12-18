<#
.SYNOPSIS
    Lists Intune-managed devices that are non-compliant, jailbroken, unencrypted or have not checked
    in for weeks, with a summary by platform.

.DESCRIPTION
    Read-only. Conditional Access that requires a compliant device is only as good as the compliance
    data behind it. The script reads every Intune managed device and returns the ones that need
    attention:

      CRITICAL  jailbroken or rooted; or compliance state noncompliant
      WARN      no sync for -StaleDays (the compliance state is old news); not encrypted; in the
                compliance grace period; compliance state error, conflict or unknown
      OK        compliant and recently synced (returned only with -IncludeAll)

    A per-platform summary (Windows, iOS, Android, macOS) is printed to the screen.

.PARAMETER StaleDays
    Days since the last Intune sync before a device counts as stale. Default 30.

.PARAMETER IncludeAll
    Return every device, not only findings.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-IntuneDeviceCompliance.ps1

.EXAMPLE
    .\Get-IntuneDeviceCompliance.ps1 -StaleDays 14 -CsvPath .\devices.csv

.NOTES
    Module: Microsoft.Graph.DeviceManagement. Delegated scope: DeviceManagementManagedDevices.Read.All.
    Role: Intune Administrator (read), Global Reader or a custom Intune read-only role.
    Verified against the installed Graph SDK model: managedDevice (DeviceName, UserPrincipalName,
    OperatingSystem, OSVersion, ComplianceState, LastSyncDateTime, IsEncrypted, JailBroken,
    ManagedDeviceOwnerType, ComplianceGracePeriodExpirationDateTime). JailBroken is text
    ("True", "False", "Unknown").
    Devices registered in Entra ID but not enrolled in Intune are not listed here.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains user and device names: keep it private and never commit it.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 3650)]
    [int]$StaleDays = 30,

    [switch]$IncludeAll,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

try { Import-Module Microsoft.Graph.DeviceManagement } catch { throw 'Install the module first: Install-Module Microsoft.Graph.DeviceManagement -Scope CurrentUser' }
$scopes = @('DeviceManagementManagedDevices.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$devices = @(Get-MgDeviceManagementManagedDevice -All)
if (-not $devices.Count) { Write-Warning 'No managed devices were returned, so nothing was checked. Check your Intune role and licence.' }

$now = Get-Date
$all = foreach ($device in $devices) {
    $state = "$($device.ComplianceState)"
    $syncDays = if ($device.LastSyncDateTime) { [int]($now - $device.LastSyncDateTime).TotalDays } else { $null }
    $findings = [System.Collections.Generic.List[string]]::new(); $hints = [System.Collections.Generic.List[string]]::new(); $status = 'OK'

    if ("$($device.JailBroken)" -eq 'True') { $status = 'CRITICAL'; $findings.Add('jailbroken or rooted'); $hints.Add('Block the device and ask the user to restore it to factory settings.') }
    if ($state -eq 'noncompliant') { $status = 'CRITICAL'; $findings.Add('noncompliant'); $hints.Add('Open the device in Intune > Device compliance to see which setting fails.') }
    $warn = [System.Collections.Generic.List[string]]::new()
    if ($state -eq 'inGracePeriod') { $warn.Add('in grace period'); $hints.Add('Fix the failing setting before the grace period ends and access is blocked.') }
    if ($state -in 'error', 'conflict', 'unknown') { $warn.Add("compliance $state"); $hints.Add('Check policy assignments for conflicts; sync the device.') }
    if ($null -eq $syncDays -or $syncDays -ge $StaleDays) { $warn.Add($(if ($null -eq $syncDays) { 'never synced' } else { "no sync for $syncDays days" })); $hints.Add('Ask the user to open Company Portal and sync, or retire the device if it is gone.') }
    if ($device.IsEncrypted -eq $false -and "$($device.OperatingSystem)" -match 'Windows|macOS|Android') { $warn.Add('not encrypted'); $hints.Add('Enforce BitLocker or FileVault (or Android encryption) through a policy.') }
    foreach ($item in $warn) { $findings.Add($item) }
    if ($status -eq 'OK' -and $warn.Count) { $status = 'WARN' }

    [pscustomobject]@{
        Status     = $status
        Device     = $device.DeviceName
        User       = $device.UserPrincipalName
        Platform   = $device.OperatingSystem
        OSVersion  = $device.OSVersion
        Ownership  = "$($device.ManagedDeviceOwnerType)"
        Compliance = $state
        LastSync   = $device.LastSyncDateTime
        Encrypted  = $device.IsEncrypted
        Findings   = $findings -join '; '
        Hint       = (@($hints) | Select-Object -Unique) -join ' '
    }
}
$all = @($all)

if ($all.Count) {
    Write-Host 'Devices by platform:'
    $all | Group-Object Platform | ForEach-Object {
        [pscustomobject]@{ Platform = $_.Name; Devices = $_.Count; Compliant = @($_.Group | Where-Object Compliance -eq 'compliant').Count
            Critical = @($_.Group | Where-Object Status -eq 'CRITICAL').Count; Warn = @($_.Group | Where-Object Status -eq 'WARN').Count }
    } | Format-Table -AutoSize | Out-Host
}
$rows = @($all | Where-Object { $IncludeAll -or $_.Status -ne 'OK' } | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Device)
Write-Host ("{0} device(s): {1} CRITICAL, {2} WARN." -f $all.Count, @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains user names)" }
if ($HtmlReport) {
    $head = '<title>Intune device compliance</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Intune device compliance</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
