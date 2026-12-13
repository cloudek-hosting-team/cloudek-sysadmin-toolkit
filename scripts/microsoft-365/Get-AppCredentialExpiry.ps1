<#
.SYNOPSIS
    Finds Entra ID app registration secrets and certificates that have expired or expire soon.

.DESCRIPTION
    Read-only. Reads app registrations with Microsoft Graph. Secret values are never returned by
    Graph and are never read. An expired secret is a common cause of an integration that stops
    working without warning.

.PARAMETER WarnDays
    Include credentials expiring within this many days. Default 30.

.EXAMPLE
    .\Get-AppCredentialExpiry.ps1 -WarnDays 60 | Sort-Object DaysLeft

.NOTES
    Needs the Microsoft.Graph.Applications module and the Application.Read.All permission.
    Status: linted and tested with stubbed Graph cmdlets; not yet run against a live tenant.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 730)]
    [int]$WarnDays = 30
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module Microsoft.Graph.Applications
Connect-MgGraph -Scopes 'Application.Read.All' -NoWelcome | Out-Null

$now = (Get-Date).ToUniversalTime()
foreach ($app in Get-MgApplication -All -Property DisplayName, AppId, PasswordCredentials, KeyCredentials) {
    $credentials = @(
        foreach ($s in @($app.PasswordCredentials)) { if ($s) { [pscustomobject]@{ Type = 'Secret'; Name = $s.DisplayName; End = $s.EndDateTime } } }
        foreach ($k in @($app.KeyCredentials)) { if ($k) { [pscustomobject]@{ Type = 'Certificate'; Name = $k.DisplayName; End = $k.EndDateTime } } }
    )
    foreach ($c in $credentials) {
        if (-not $c.End) { continue }
        $days = [int][math]::Floor(($c.End.ToUniversalTime() - $now).TotalDays)
        if ($days -le $WarnDays) {
            [pscustomobject]@{
                Application = $app.DisplayName
                AppId       = $app.AppId
                Type        = $c.Type
                Credential  = $c.Name
                Expires     = $c.End.ToString('yyyy-MM-dd')
                DaysLeft    = $days
                Status      = if ($days -lt 0) { 'EXPIRED' } else { 'EXPIRING' }
            }
        }
    }
}
