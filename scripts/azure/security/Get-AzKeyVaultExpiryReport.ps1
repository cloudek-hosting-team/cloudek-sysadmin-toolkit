<#
.SYNOPSIS
    Finds Key Vault secrets, certificates and keys that have expired or expire soon, and vaults
    without soft delete or purge protection.

.DESCRIPTION
    Read-only. Reads vault settings with Get-AzKeyVault and item metadata (name, enabled, expiry)
    with Get-AzKeyVaultSecret, Get-AzKeyVaultCertificate and Get-AzKeyVaultKey. Secret values are
    never read: the list calls return metadata only.

    Verdicts:
      OK        vault: soft delete and purge protection on
      WARN      vault: purge protection off; item: expires within -WarnDays, or has no expiry date
                (secrets and keys only, when -FlagNoExpiry is used)
      CRITICAL  vault: soft delete off; item: enabled and already expired
      UNKNOWN   the vault's items could not be listed (no data-plane permission, or the firewall
                blocks your IP address)

.PARAMETER WarnDays
    Report items expiring within this many days. Default 30.

.PARAMETER FlagNoExpiry
    Also report enabled secrets and keys that have no expiry date.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzKeyVaultExpiryReport.ps1 -WarnDays 60 | Sort-Object DaysLeft | Format-Table Vault, Kind, Name, Expires, DaysLeft, Status

.NOTES
    Minimum role: Reader on the subscription for vault settings, plus data-plane read of metadata:
    the "Key Vault Reader" role on vaults that use Azure RBAC, or List permission for secrets,
    certificates and keys in the access policy of vaults that use access policies.
    Modules: Az.Accounts, Az.KeyVault. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: PSKeyVault EnableSoftDelete, EnablePurgeProtection, EnableRbacAuthorization and
    PublicNetworkAccess, and item properties Name, Enabled and Expires checked against the installed
    module. A certificate's own expiry and its secret/key share a date; certificate-backed secrets
    and keys (managed by the certificate) are skipped to avoid duplicates.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(0, 3650)]
    [int]$WarnDays = 30,
    [switch]$FlagNoExpiry,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Export-Report {
    # Optional CSV and HTML copies of the result. Values are HTML-encoded by ConvertTo-Html.
    param([object[]]$Rows, [string]$Title, [string]$Csv, [string]$Html)
    if ($Csv) { $Rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding utf8 }
    if ($Html) {
        $head = '<title>{0}</title><style>body{{font-family:Segoe UI,Arial,sans-serif;font-size:13px}}table{{border-collapse:collapse}}th,td{{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}}th{{background:#f3f3f3}}</style>' -f [System.Net.WebUtility]::HtmlEncode($Title)
        $intro = '<h1>{0}</h1><p>Read-only report generated {1} UTC.</p>' -f [System.Net.WebUtility]::HtmlEncode($Title), (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd HH:mm')
        $document = ($Rows | ConvertTo-Html -Head $head -PreContent $intro | Out-String) -replace '<td>CRITICAL</td>', '<td style="background:#f8d7da">CRITICAL</td>' -replace '<td>WARN</td>', '<td style="background:#fff3cd">WARN</td>' -replace '<td>UNKNOWN</td>', '<td style="background:#e2e3e5">UNKNOWN</td>'
        $document | Out-File -LiteralPath $Html -Encoding utf8
    }
}

$context = Get-AzContext
if (-not $context -or -not $context.Subscription) { throw 'No subscription selected. Run Connect-AzAccount, then Set-AzContext -Subscription <name or id>.' }

$now = (Get-Date).ToUniversalTime()
$rows = foreach ($listed in @(Get-AzKeyVault)) {
    # The list call returns identity items; read each vault for its settings.
    $vault = Get-AzKeyVault -VaultName $listed.VaultName -ResourceGroupName $listed.ResourceGroupName
    $vaultStatus = 'OK'; $vaultFix = ''
    if ($vault.EnableSoftDelete -eq $false) { $vaultStatus = 'CRITICAL'; $vaultFix = 'Soft delete is off: a deleted secret is gone at once. Recreate the vault with soft delete (it cannot be turned on for some legacy vaults) or migrate.' }
    elseif (-not $vault.EnablePurgeProtection) { $vaultStatus = 'WARN'; $vaultFix = 'Turn on purge protection so deleted items cannot be purged before the retention period ends. This cannot be turned off again.' }
    [pscustomobject]@{
        Vault = $vault.VaultName; ResourceGroup = $vault.ResourceGroupName; Kind = 'Vault settings'; Name = ''
        Enabled = $null; Expires = $null; DaysLeft = $null
        Detail = 'softDelete={0}; purgeProtection={1}; rbac={2}; publicNetwork={3}' -f $vault.EnableSoftDelete, [bool]$vault.EnablePurgeProtection, [bool]$vault.EnableRbacAuthorization, $vault.PublicNetworkAccess
        Status = $vaultStatus; Fix = $vaultFix
    }

    try {
        $certificates = @(Get-AzKeyVaultCertificate -VaultName $vault.VaultName)
        $certificateNames = @($certificates | ForEach-Object { $_.Name })
        $items = @(
            foreach ($c in $certificates) { [pscustomobject]@{ Kind = 'Certificate'; Item = $c } }
            foreach ($s in @(Get-AzKeyVaultSecret -VaultName $vault.VaultName)) { if ($certificateNames -notcontains $s.Name) { [pscustomobject]@{ Kind = 'Secret'; Item = $s } } }
            foreach ($k in @(Get-AzKeyVaultKey -VaultName $vault.VaultName)) { if ($certificateNames -notcontains $k.Name) { [pscustomobject]@{ Kind = 'Key'; Item = $k } } }
        )
    } catch {
        [pscustomobject]@{ Vault = $vault.VaultName; ResourceGroup = $vault.ResourceGroupName; Kind = 'Items'; Name = ''; Enabled = $null; Expires = $null; DaysLeft = $null; Detail = $_.Exception.Message; Status = 'UNKNOWN'; Fix = 'Grant Key Vault Reader (RBAC vaults) or List in the access policy, and allow your IP address in the vault firewall, then run again.' }
        continue
    }

    foreach ($entry in $items) {
        $item = $entry.Item
        if (-not $item.Enabled) { continue }
        if (-not $item.Expires) {
            if ($FlagNoExpiry -and $entry.Kind -ne 'Certificate') {
                [pscustomobject]@{ Vault = $vault.VaultName; ResourceGroup = $vault.ResourceGroupName; Kind = $entry.Kind; Name = $item.Name; Enabled = $true; Expires = $null; DaysLeft = $null; Detail = 'no expiry date'; Status = 'WARN'; Fix = 'Set an expiry date and a rotation process so the item does not live for ever.' }
            }
            continue
        }
        $days = [int][math]::Floor((([datetime]$item.Expires).ToUniversalTime() - $now).TotalDays)
        if ($days -gt $WarnDays) { continue }
        $expired = $days -lt 0
        [pscustomobject]@{
            Vault = $vault.VaultName; ResourceGroup = $vault.ResourceGroupName; Kind = $entry.Kind; Name = $item.Name
            Enabled = $true; Expires = ([datetime]$item.Expires).ToString('yyyy-MM-dd'); DaysLeft = $days
            Detail = if ($expired) { 'expired' } else { 'expiring' }
            Status = if ($expired) { 'CRITICAL' } else { 'WARN' }
            Fix = if ($entry.Kind -eq 'Certificate') { 'Renew the certificate (or turn on auto-renewal with an integrated CA) and update every service that uses it.' } else { 'Rotate the value, update the apps that read it, then set a new expiry date.' }
        }
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure Key Vault expiry and protection: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
