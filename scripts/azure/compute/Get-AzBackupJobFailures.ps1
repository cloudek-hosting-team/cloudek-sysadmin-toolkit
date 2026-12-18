<#
.SYNOPSIS
    Lists failed and partly failed Azure Backup jobs from every Recovery Services vault in the
    subscription.

.DESCRIPTION
    Read-only. Reads vaults with Get-AzRecoveryServicesVault and their jobs with
    Get-AzRecoveryServicesBackupJob for the last -Days days. Covers every workload the vault backs
    up (Azure VMs, SQL or SAP HANA in VMs, Azure Files, MARS agents).

    Verdicts:
      OK        the vault had no failed or warning jobs (one summary row per vault)
      WARN      job completed with warnings
      CRITICAL  job failed
      UNKNOWN   the vault's jobs could not be read

.PARAMETER Days
    How far back to look. The job API accepts at most 30 days per query. Default 7.

.PARAMETER CsvPath
    Also write the results to this CSV file.

.PARAMETER HtmlReport
    Also write the results to this HTML file.

.EXAMPLE
    .\Get-AzBackupJobFailures.ps1 -Days 14 | Where-Object Status -ne 'OK' | Format-Table Vault, Workload, Operation, StartTime, Status

.NOTES
    Minimum role: Reader on the subscription (Backup Reader on the vaults also works).
    Modules: Az.Accounts, Az.RecoveryServices. Run Connect-AzAccount and pick the subscription with
    Set-AzContext before running.
    Verified: Get-AzRecoveryServicesBackupJob -VaultId/-From/-To/-Status and the job properties
    WorkloadName, Operation, Status, StartTime, EndTime, BackupManagementType and JobId checked against
    the installed module. -From and -To must be UTC. Error details need
    Get-AzRecoveryServicesBackupJobDetail, which this script does not call to stay fast.
    Status: linted and tested with stubbed cmdlets; not yet run against a live subscription.
#>
[CmdletBinding()]
param(
    [ValidateRange(1, 30)]
    [int]$Days = 7,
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

$to = (Get-Date).ToUniversalTime()
$from = $to.AddDays(-$Days)
$rows = foreach ($vault in @(Get-AzRecoveryServicesVault)) {
    try {
        $jobs = @(
            foreach ($state in 'Failed', 'CompletedWithWarnings') {
                Get-AzRecoveryServicesBackupJob -VaultId $vault.ID -From $from -To $to -Status $state
            }
        )
    } catch {
        [pscustomobject]@{ Vault = $vault.Name; ResourceGroup = $vault.ResourceGroupName; Workload = ''; Type = ''; Operation = ''; StartTime = $null; EndTime = $null; JobStatus = ''; Status = 'UNKNOWN'; Fix = "Could not read jobs: $($_.Exception.Message)"; JobId = '' }
        continue
    }
    if ($jobs.Count -eq 0) {
        [pscustomobject]@{ Vault = $vault.Name; ResourceGroup = $vault.ResourceGroupName; Workload = '(all)'; Type = ''; Operation = ''; StartTime = $null; EndTime = $null; JobStatus = "no failed jobs in $Days days"; Status = 'OK'; Fix = ''; JobId = '' }
        continue
    }
    foreach ($job in $jobs | Sort-Object StartTime -Descending) {
        $failed = $job.Status -eq 'Failed'
        [pscustomobject]@{
            Vault         = $vault.Name
            ResourceGroup = $vault.ResourceGroupName
            Workload      = $job.WorkloadName
            Type          = [string]$job.BackupManagementType
            Operation     = $job.Operation
            StartTime     = $job.StartTime
            EndTime       = $job.EndTime
            JobStatus     = $job.Status
            Status        = if ($failed) { 'CRITICAL' } else { 'WARN' }
            Fix           = if ($failed) { "Run Get-AzRecoveryServicesBackupJobDetail -VaultId <vault id> -JobId $($job.JobId) to read the error code, fix the cause and run an on-demand backup." } else { 'Read the job details: warnings often mean some files or a database were skipped.' }
            JobId         = $job.JobId
        }
    }
}
$rows = @($rows)
Export-Report -Rows $rows -Title "Azure Backup job failures, last $Days days: $($context.Subscription.Name)" -Csv $CsvPath -Html $HtmlReport
$rows
