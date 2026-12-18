# Azure scripts (Az PowerShell)

24 read-only checks for Azure admins. Each one answers a question you would otherwise click through the portal for, gives every row an **OK / WARN / CRITICAL** verdict (or **UNKNOWN** when something could not be read) and a short **Fix** hint.

Nothing here creates, changes or deletes anything in Azure. The scripts call `Get-` and `Search-` cmdlets only, plus `Invoke-AzCostManagementQuery`, which is a read-only query. CI checks this for every script.

## Start with your question
| If you are asking | Run |
|---|---|
| What are we paying for that nobody uses? | [`Get-AzOrphanedResources.ps1`](cost/Get-AzOrphanedResources.ps1) |
| Why did the bill go up this month? | [`Get-AzCostByResourceGroup.ps1`](cost/Get-AzCostByResourceGroup.ps1) |
| Which VMs would we lose if the disk died today? | [`Get-AzVmBackupCoverage.ps1`](compute/Get-AzVmBackupCoverage.ps1) |
| Is RDP or SSH open to the whole Internet? | [`Get-AzNsgOpenToInternet.ps1`](network/Get-AzNsgOpenToInternet.ps1) |
| Why can't I reach this VM on port 443? | [`Test-AzVmConnectivity.ps1`](compute/Test-AzVmConnectivity.ps1) |
| Which certificates and secrets expire next month? | [`Get-AzKeyVaultExpiryReport.ps1`](security/Get-AzKeyVaultExpiryReport.ps1) |
| Who can do anything in this subscription? | [`Get-AzPrivilegedRoleAssignments.ps1`](security/Get-AzPrivilegedRoleAssignments.ps1) |

## Governance and inventory
| Script | What it answers |
|---|---|
| [`Get-AzResourceInventory.ps1`](governance/Get-AzResourceInventory.ps1) | Every resource with its tags; which are untagged or missing required tags? |
| [`Get-AzResourceLockReport.ps1`](governance/Get-AzResourceLockReport.ps1) | Are resource groups, vaults, Key Vaults and DNS zones protected by a delete lock? |
| [`Get-AzPolicyComplianceSummary.ps1`](governance/Get-AzPolicyComplianceSummary.ps1) | Which Azure Policy assignments have non-compliant resources, and how many? |
| [`Get-AzDiagnosticSettingsCoverage.ps1`](governance/Get-AzDiagnosticSettingsCoverage.ps1) | Is the Activity Log exported, and do key resources send their logs anywhere? |
| [`Get-AzQuotaUsage.ps1`](governance/Get-AzQuotaUsage.ps1) | Which compute, network and storage quotas are close to their limit? |
| [`Get-AzActivityLogChanges.ps1`](governance/Get-AzActivityLogChanges.ps1) | What was deleted, who got access, and which locks, policies or log settings were removed? |

## Cost
| Script | What it answers |
|---|---|
| [`Get-AzOrphanedResources.ps1`](cost/Get-AzOrphanedResources.ps1) | Unattached disks, unused public IPs, detached NICs, old snapshots, empty App Service plans |
| [`Get-AzCostByResourceGroup.ps1`](cost/Get-AzCostByResourceGroup.ps1) | Cost by resource group this month versus the same days last month, top movers first |
| [`Get-AzBudgetCoverage.ps1`](cost/Get-AzBudgetCoverage.ps1) | Is there a budget with alerts, and how much of it is spent? |
| [`Get-AzAdvisorDigest.ps1`](cost/Get-AzAdvisorDigest.ps1) | Azure Advisor recommendations as a sorted to-do list, or a count by category |

## Compute and backup
| Script | What it answers |
|---|---|
| [`Get-AzVmInventory.ps1`](compute/Get-AzVmInventory.ps1) | VMs with size, OS, power state, backup status and pending critical/security updates |
| [`Get-AzVmBackupCoverage.ps1`](compute/Get-AzVmBackupCoverage.ps1) | Which VMs have no Azure Backup, or a last recovery point that is too old? |
| [`Get-AzBackupJobFailures.ps1`](compute/Get-AzBackupJobFailures.ps1) | Which backup jobs failed or completed with warnings, in every Recovery Services vault? |
| [`Test-AzVmConnectivity.ps1`](compute/Test-AzVmConnectivity.ps1) | Which effective NSG rule and route decide whether a port on this VM is reachable? |

## Network
| Script | What it answers |
|---|---|
| [`Get-AzNsgOpenToInternet.ps1`](network/Get-AzNsgOpenToInternet.ps1) | NSG rules open to the Internet, especially RDP, SSH, SMB, WinRM and database ports |
| [`Get-AzPublicEndpointInventory.ps1`](network/Get-AzPublicEndpointInventory.ps1) | Every public IP and every PaaS service with public network access on |

## Security
| Script | What it answers |
|---|---|
| [`Get-AzStorageSecurityReport.ps1`](security/Get-AzStorageSecurityReport.ps1) | Storage accounts with anonymous blob access, shared key access, old TLS or open networks |
| [`Get-AzKeyVaultExpiryReport.ps1`](security/Get-AzKeyVaultExpiryReport.ps1) | Expired or expiring secrets, certificates and keys; vaults without purge protection |
| [`Get-AzPrivilegedRoleAssignments.ps1`](security/Get-AzPrivilegedRoleAssignments.ps1) | Owners, Contributors and access admins; guests, deleted principals, direct user assignments |
| [`Get-AzManagedIdentityRoles.ps1`](security/Get-AzManagedIdentityRoles.ps1) | Managed identities and their roles; which ones could take over the subscription? |
| [`Get-AzDefenderSecureScore.ps1`](security/Get-AzDefenderSecureScore.ps1) | Defender for Cloud secure score, the controls losing most points, Defender plans |
| [`Get-AzDefenderRecommendations.ps1`](security/Get-AzDefenderRecommendations.ps1) | Unhealthy Defender recommendations by severity, with the remediation text |
| [`Get-AzSqlSecurityReport.ps1`](security/Get-AzSqlSecurityReport.ps1) | Azure SQL servers with open firewall rules, auditing off, old TLS or no Entra admin |
| [`Get-AzAppServiceSecurity.ps1`](security/Get-AzAppServiceSecurity.ps1) | Web and function apps with HTTP allowed, old TLS, plain FTP or an out-of-support runtime |

## Quick start
```powershell
Install-Module Az -Scope CurrentUser        # or only the modules a script's help lists
Connect-AzAccount
Set-AzContext -Subscription 'Production'    # scripts without -SubscriptionId check this subscription

Get-Help .\scripts\azure\network\Get-AzNsgOpenToInternet.ps1 -Full
.\scripts\azure\network\Get-AzNsgOpenToInternet.ps1 | Where-Object Status -ne 'OK'
.\scripts\azure\cost\Get-AzOrphanedResources.ps1 -HtmlReport .\orphaned.html
```

- **Scope.** Scripts that use Azure Resource Graph (inventory, orphaned resources, public endpoints, VM inventory and backup coverage, storage) take `-SubscriptionId` and can cover many subscriptions in one run. The others check the subscription selected with `Set-AzContext`; loop over `Get-AzSubscription` yourself to cover more.
- **Output.** Every script returns objects, so you can sort, filter and pipe them. `-CsvPath` and `-HtmlReport` also write a file; the HTML report colours WARN, CRITICAL and UNKNOWN.
- **Permissions.** Each script's `NOTES` lists the minimum role. Most need only **Reader**. Exceptions: `Test-AzVmConnectivity.ps1` (needs the effective NSG and route actions, for example Network Contributor), Key Vault items (Key Vault Reader or a List access policy), and cost (Cost Management Reader).
- **Sign-in.** The scripts never sign in for you and never store credentials or subscription IDs. Use `Connect-AzAccount` with your own account, a managed identity or a workload identity.

## How these were tested
- Every cmdlet, parameter and output property used was checked against the Az modules from the PowerShell Gallery (December 2026). Resource Graph property paths come from Microsoft Learn articles and the ARM REST references; anything not confirmed is marked in the script's `NOTES`.
- CI parses every script, runs PSScriptAnalyzer and runs behaviour tests with stubbed Az cmdlets ([`tests/Scripts.Tests.ps1`](../../tests/Scripts.Tests.ps1)).
- **None of these scripts has been run against a live subscription yet.** Try them in a test subscription first, and report anything that does not match what you see in the portal.

Reports name your subscriptions, resources and people. Keep them out of git and share them only with people who should see them.
