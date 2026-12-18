# Windows Server scripts

Read-only PowerShell checks for Windows Server troubleshooting, inventory, patching, upgrades and recovery.
Every script returns objects with a **Status** of `OK`, `WARN`, `CRITICAL` or `UNKNOWN` and a short **Fix** hint,
accepts `-CsvPath` and `-HtmlReport`, and reaches other servers through PowerShell remoting (`-ComputerName`) as the
signed-in user. No credentials are stored or requested. `UNKNOWN` means the check could not run: never read it as healthy.

Run `Get-Help .\<script>.ps1 -Full` for parameters, examples and the rights each script needs.

**Testing status:** these scripts are parsed, linted with PSScriptAnalyzer and (for several) tested with stubbed
cmdlets. They have **not been run on Windows Server yet**. Try them on a test server first.

## Start with your problem
| If you are asking | Run |
|---|---|
| Is this server healthy right now? | [`Get-ServerHealthSnapshot.ps1`](Get-ServerHealthSnapshot.ps1) |
| What do these errors in Event Viewer mean? | [`Get-EventLogTriage.ps1`](Get-EventLogTriage.ps1) |
| Why did the server restart, and why is boot slow? | [`Get-UnexpectedShutdownReport.ps1`](Get-UnexpectedShutdownReport.ps1) |
| Is it patched? Did updates fail? | [`Get-PatchCompliance.ps1`](Get-PatchCompliance.ps1) |
| Can I upgrade it in place? | [`Test-InPlaceUpgradeReadiness.ps1`](Test-InPlaceUpgradeReadiness.ps1) |
| Could we restore it tonight? | [`Get-BackupReadiness.ps1`](Get-BackupReadiness.ps1) |
| The disk is full: what can go? | [`Get-DiskCleanupCandidates.ps1`](Get-DiskCleanupCandidates.ps1) (dry run, deletes nothing) |

## Troubleshooting
| Script | What it answers |
|---|---|
| [`Get-ServerHealthSnapshot.ps1`](Get-ServerHealthSnapshot.ps1) | CPU, memory, disks, stopped automatic services and uptime, for one or many servers |
| [`Get-EventLogTriage.ps1`](Get-EventLogTriage.ps1) | Top errors in System/Application with plain-English meaning of common event IDs |
| [`Get-UnexpectedShutdownReport.ps1`](Get-UnexpectedShutdownReport.ps1) | Unclean restarts, blue screens, planned restarts and slow boots on a timeline |
| [`Test-TimeSync.ps1`](Test-TimeSync.ps1) | Time source and clock offset (Kerberos breaks at 5 minutes) |
| [`Test-DnsResolution.ps1`](Test-DnsResolution.ps1) | Resolves names against every configured DNS server and compares answers |
| [`Test-NetworkPath.ps1`](Test-NetworkPath.ps1) | DNS, route, ping, TCP ports and path MTU from the server that has the problem |
| [`Get-DiskCleanupCandidates.ps1`](Get-DiskCleanupCandidates.ps1) | Size of temp, update cache, logs, dumps and old profiles, with safe cleanup steps |

## Inventory
| Script | What it answers |
|---|---|
| [`Get-InstalledSoftwareInventory.ps1`](Get-InstalledSoftwareInventory.ps1) | Installed programs, roles and features; flags SMB1, PowerShell 2.0, old .NET |
| [`Get-ScheduledTaskAudit.ps1`](Get-ScheduledTaskAudit.ps1) | Non-Microsoft tasks: who they run as, failures, stored passwords, risky paths |
| [`Get-ServiceAccountAudit.ps1`](Get-ServiceAccountAudit.ps1) | "Runs as" account for every service, unquoted paths, where an account is used |
| [`Get-ListeningPorts.ps1`](Get-ListeningPorts.ps1) | Every listening port with its process and service |
| [`Get-HyperVInventory.ps1`](Get-HyperVInventory.ps1) | Hyper-V hosts and VMs, old checkpoints, versions, replication |
| [`Get-FailoverClusterHealth.ps1`](Get-FailoverClusterHealth.ps1) | Nodes, quorum, roles, resources, CSVs, networks and recent cluster errors |

## Security configuration
| Script | What it answers |
|---|---|
| [`Get-FirewallRuleReview.ps1`](Get-FirewallRuleReview.ps1) | Firewall profiles and inbound rules open to any address |
| [`Get-SmbShareAudit.ps1`](Get-SmbShareAudit.ps1) | Shares and folder permissions open to Everyone or Domain Users |
| [`Get-TlsProtocolConfiguration.ps1`](Get-TlsProtocolConfiguration.ps1) | SCHANNEL protocols, .NET strong crypto and weak cipher suites |
| [`Test-ServiceCertificateBinding.ps1`](Test-ServiceCertificateBinding.ps1) | Certificates bound to RDP, WinRM HTTPS and HTTP.sys: missing, expired, expiring |
| [`Get-BitLockerStatus.ps1`](Get-BitLockerStatus.ps1) | BitLocker protection, suspended volumes, missing recovery passwords |
| [`Get-PrintSpoolerExposure.ps1`](Get-PrintSpoolerExposure.ps1) | Spooler running without need (DCs) and unsafe Point and Print settings |
| [`Compare-SecurityBaseline.ps1`](Compare-SecurityBaseline.ps1) | Local security policy vs recommended values or a saved baseline (drift) |

## Patching, upgrade and recovery
| Script | What it answers |
|---|---|
| [`Get-PatchCompliance.ps1`](Get-PatchCompliance.ps1) | OS build, days since last update, failed updates, required KB or minimum build |
| [`Test-InPlaceUpgradeReadiness.ps1`](Test-InPlaceUpgradeReadiness.ps1) | Supported upgrade path, disk, roles, drivers, BitLocker, pending reboot |
| [`Get-BackupReadiness.ps1`](Get-BackupReadiness.ps1) | Windows Server Backup results, restore points, VSS writers and shadow copies |

## Earlier scripts in this folder
[`Get-ServerEndOfSupport.ps1`](Get-ServerEndOfSupport.ps1), [`Get-PendingRebootAndUptime.ps1`](Get-PendingRebootAndUptime.ps1),
[`Get-CertificateExpiry.ps1`](Get-CertificateExpiry.ps1), [`Get-SmbSecurityStatus.ps1`](Get-SmbSecurityStatus.ps1),
[`Get-LocalAdministrators.ps1`](Get-LocalAdministrators.ps1), [`Get-DiskSpaceReport.ps1`](Get-DiskSpaceReport.ps1).

## What was verified
Upgrade paths, the 32 GB minimum disk size, the SCHANNEL `Enabled` value, the Windows Update `OperationResultCode`
values and the IIS `logEventOnRecycle` default were checked against Microsoft Learn in December 2026. Event ID meanings,
Point and Print registry values, `Get-WBSummary` property names and the .NET strong-crypto values are from Microsoft
guidance but were not re-verified for this release; each script's NOTES says which.
