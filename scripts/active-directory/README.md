# Active Directory toolkit

PowerShell checks for on-premises Active Directory: health, security and vulnerabilities, best practice, inventory, troubleshooting, upgrades and recovery. Every check returns objects with a clear verdict (`OK`, `INFO`, `WARN`, `CRITICAL` or `UNKNOWN`) and a short fix hint, and can also write an HTML report (`-HtmlReport`) and a CSV file (`-CsvPath`).

**Read-only.** Every script only reads, with one exception: [`Restore-AdDeletedObject.ps1`](recovery/Restore-AdDeletedObject.ps1) can restore deleted objects from the AD Recycle Bin. It is a dry run by default: it changes nothing unless you add `-Restore`, and even then it asks for confirmation and supports `-WhatIf`. No script weakens a security setting.

## Quick start

Run from a domain-joined Windows machine with the ActiveDirectory module (RSAT) installed, in Windows PowerShell 5.1 or PowerShell 7.

```powershell
# Health, security and best-practice checks in one HTML report
.\Invoke-AdHealthCheck.ps1 -HtmlReport .\ad-health.html

# Every area, against a chosen domain controller
.\Invoke-AdHealthCheck.ps1 -Area All -Server dc01.example.com

# See what would run, without running anything
.\Invoke-AdHealthCheck.ps1 -Area All -ListOnly

# One check on its own
.\security\Get-AdKrbtgtPasswordAge.ps1 | Format-Table
```

[`Invoke-AdHealthCheck.ps1`](Invoke-AdHealthCheck.ps1) runs every script in the chosen areas (`-Area Health, Security, BestPractice, Inventory, Troubleshooting, Upgrade, Recovery` or `All`; filter with `-Include` and `-Exclude`), and builds one HTML report with a summary and a section per script. It skips scripts that need input (for example `-Identity`) and scripts that can change anything, and lists them in the report under "Scripts not run". A script that fails becomes an `UNKNOWN` row; the run carries on.

`UNKNOWN` never means safe: it usually means missing rights (many DC-level checks need local administrator on the DCs) or a DC that could not be reached. Reports name servers and accounts, so keep them private.

## Scripts

The **Rights** column is the least the script needs. Details, every parameter and examples are in each script's help: `Get-Help .\health\Invoke-AdDcDiag.ps1 -Full`.

### Health

| Script | What it checks | Rights |
|---|---|---|
| [`Find-AdLingeringObjects.ps1`](health/Find-AdLingeringObjects.ps1) | Looks for signs of lingering objects: strict replication consistency settings and the Directory Service events that report lingering objects or a DC past the tombstone lifetime. | Local administrator on the DCs (registry over CIM) and Event Log Readers |
| [`Get-AdDcEventErrors.ps1`](health/Get-AdDcEventErrors.ps1) | Summarises recent errors in the logs that matter on a domain controller. | Event Log Readers on the DCs (local administrator also works) |
| [`Get-AdDcServiceStatus.ps1`](health/Get-AdDcServiceStatus.ps1) | Checks the services and free disk space every domain controller needs. | Remote CIM read access on the DCs (local administrator or a delegated WMI right) |
| [`Get-AdFsmoRoleHolders.ps1`](health/Get-AdFsmoRoleHolders.ps1) | Lists the five FSMO role holders, checks they answer, and reports how much of the RID pool is left. | Domain Users (read) |
| [`Get-AdReplicationHealth.ps1`](health/Get-AdReplicationHealth.ps1) | Shows every inbound replication link in the forest with its last success, failures and latency. | Domain Users (read) |
| [`Get-AdSysvolDfsrHealth.ps1`](health/Get-AdSysvolDfsrHealth.ps1) | Checks that SYSVOL is shared, ready and replicating with DFSR on every domain controller. | Local administrator on the DCs for CIM, registry and event log reads (a member of Domain Admins, or a delegated account with remote WMI and Event Log Readers rights) |
| [`Get-AdTimeSyncHierarchy.ps1`](health/Get-AdTimeSyncHierarchy.ps1) | Shows where every domain controller gets its time from and how far its clock is off. | Domain Users for /stripchart; /query /computer may need local admin on the DC |
| [`Get-AdTombstoneLifetime.ps1`](health/Get-AdTombstoneLifetime.ps1) | Reports the tombstone and deleted-object lifetimes and finds DCs that have not replicated for longer than the tombstone lifetime. | Domain Users (read) |
| [`Invoke-AdDcDiag.ps1`](health/Invoke-AdDcDiag.ps1) | Runs dcdiag against each domain controller and turns the text into one object per test. | Domain Users can run most tests; some (for example the event log tests) need local admin rights on the DC |
| [`Test-AdDcConnectivity.ps1`](health/Test-AdDcConnectivity.ps1) | Tests from this computer the TCP ports clients and other DCs use to reach each domain controller. | Domain Users |
| [`Test-AdDnsHealth.ps1`](health/Test-AdDnsHealth.ps1) | Checks the DNS records Active Directory depends on: DC locator SRV records, DC host records and the per-DC _msdcs CNAME used by replication. | Domain Users |
| [`Test-AdSiteCoverage.ps1`](health/Test-AdSiteCoverage.ps1) | Finds gaps in the AD site design: sites without DCs or GCs, sites without subnets, subnets without a site, sites not in any site link, and clients logging on from unknown subnets. | Domain Users (read). -ScanNetlogonLog needs local admin on the DCs |

### Security and vulnerabilities

| Script | What it checks | Rights |
|---|---|---|
| [`Find-AdAsRepRoastableAccounts.ps1`](security/Find-AdAsRepRoastableAccounts.ps1) | Finds accounts that do not require Kerberos pre-authentication (AS-REP roastable). | Domain Users (read) |
| [`Find-AdGppPasswords.ps1`](security/Find-AdGppPasswords.ps1) | Searches SYSVOL for Group Policy Preferences files that still contain a cpassword, and optionally for logon scripts with passwords in them. Never prints the secret. | Domain Users (SYSVOL is readable by every authenticated user, which is exactly why these files are dangerous) |
| [`Get-AdAdminSdHolderReport.ps1`](security/Get-AdAdminSdHolderReport.ps1) | Checks AdminSDHolder for unexpected write permissions and finds accounts left with adminCount=1 after they stopped being privileged. | Domain Users (read; nTSecurityDescriptor is readable by Authenticated Users by default) |
| [`Get-AdCsTemplateRisk.ps1`](security/Get-AdCsTemplateRisk.ps1) | Reviews Active Directory Certificate Services (AD CS) templates for well-known misconfigurations (ESC1 to ESC4 in SpecterOps' "Certified Pre-Owned" research). | Domain Users (read) |
| [`Get-AdDangerousAcl.ps1`](security/Get-AdDangerousAcl.ps1) | Finds non-admin principals with controlling rights on the most sensitive AD objects: the domain root, AdminSDHolder, the Domain Controllers OU, the Users and Computers containers and every Group Policy object. | Domain Users (read) |
| [`Get-AdDcSyncRights.ps1`](security/Get-AdDcSyncRights.ps1) | Lists every principal that can replicate secrets from the domain (DCSync). | Domain Users (read) |
| [`Get-AdDelegationReport.ps1`](security/Get-AdDelegationReport.ps1) | Lists every account and computer trusted for Kerberos delegation: unconstrained, constrained (with or without protocol transition) and resource-based constrained delegation (RBCD). | Domain Users (read) |
| [`Get-AdKerberosEncryptionTypes.ps1`](security/Get-AdKerberosEncryptionTypes.ps1) | Finds accounts, trusts and domain controllers that still depend on DES or RC4 for Kerberos. | Domain Users (read); -IncludeDcRegistry needs local admin on the DCs |
| [`Get-AdKrbtgtPasswordAge.ps1`](security/Get-AdKrbtgtPasswordAge.ps1) | Reports the password age of krbtgt and every RODC krbtgt_<number> account. | Domain Users (read) |
| [`Get-AdLapsCoverage.ps1`](security/Get-AdLapsCoverage.ps1) | Shows which enabled computers have a LAPS-managed local administrator password (Windows LAPS or legacy Microsoft LAPS) and which passwords are overdue for rotation. | Read access to the expiration attributes (Domain Users can read them by default; the password attributes themselves stay protected) |
| [`Get-AdMachineAccountQuota.ps1`](security/Get-AdMachineAccountQuota.ps1) | Reports ms-DS-MachineAccountQuota and the computers that were created by ordinary users. | Domain Users (read) |
| [`Get-AdPasswordHygiene.ps1`](security/Get-AdPasswordHygiene.ps1) | Finds enabled user accounts with weak password settings: password not required, reversible encryption, DES-only, password never expires and very old passwords. | Domain Users (read) |
| [`Get-AdSidHistory.ps1`](security/Get-AdSidHistory.ps1) | Lists accounts and groups that carry SID history and flags entries that grant hidden privileges. | Domain Users (read) |
| [`Get-PrivilegedGroupMembers.ps1`](security/Get-PrivilegedGroupMembers.ps1) | Lists members of the most privileged Active Directory groups (recursive) with a verdict for each, for a privileged-access review. | Domain Users (read) |
| [`Get-SpnServiceAccounts.ps1`](security/Get-SpnServiceAccounts.ps1) | Lists Kerberoastable user accounts (user accounts with a service principal name) and why each one deserves a review. | Domain Users (read) |
| [`Get-StaleAdAccounts.ps1`](security/Get-StaleAdAccounts.ps1) | Finds enabled Active Directory user and computer accounts that have not signed in for N days. | Domain Users (read) |
| [`Test-AdAnonymousAccess.ps1`](security/Test-AdAnonymousAccess.ps1) | Checks the settings that open Active Directory to anonymous or very broad reads: the Pre-Windows 2000 Compatible Access group, anonymous LDAP operations (dSHeuristics) and the Guest account. | Domain Users (read) |
| [`Test-AdDcPrintSpooler.ps1`](security/Test-AdDcPrintSpooler.ps1) | Checks whether the Print Spooler service is running on domain controllers. | Remote CIM read access on the DCs |
| [`Test-AdDcSmbSecurity.ps1`](security/Test-AdDcSmbSecurity.ps1) | Checks SMBv1 and SMB signing on every domain controller. | Remote CIM read access on the DCs (local administrator) |
| [`Test-AdLdapSigning.ps1`](security/Test-AdLdapSigning.ps1) | Checks LDAP signing and LDAP channel binding on every domain controller and shows whether clients still use unsigned or clear-text binds. | Local administrator on the DCs (registry over CIM) and Event Log Readers |
| [`Test-AdNtlmPolicy.ps1`](security/Test-AdNtlmPolicy.ps1) | Checks NTLM and LM settings on every domain controller and looks for NTLMv1 logons. | Local administrator on the DCs (registry over CIM, Security log) |

### Best practice

| Script | What it checks | Rights |
|---|---|---|
| [`Get-AdDefaultGpoReview.ps1`](best-practice/Get-AdDefaultGpoReview.ps1) | Reviews the Default Domain Policy and Default Domain Controllers Policy: present, linked, enabled, versions in step between AD and SYSVOL, and not used for unrelated settings. | Domain Users (read AD and SYSVOL) |
| [`Get-AdFunctionalLevel.ps1`](best-practice/Get-AdFunctionalLevel.ps1) | Reports the forest and domain functional levels, the lowest DC operating system, and how far the levels could be raised. | Domain Users (read) |
| [`Get-AdGroupHygiene.ps1`](best-practice/Get-AdGroupHygiene.ps1) | Finds empty groups, deep or circular group nesting, and groups that contain everyone. | Domain Users (read) |
| [`Get-AdOuDelegationReport.ps1`](best-practice/Get-AdOuDelegationReport.ps1) | Lists who has been delegated rights on each organizational unit, translated into readable rights and object types. | Domain Users (read) |
| [`Get-AdPasswordPolicyReview.ps1`](best-practice/Get-AdPasswordPolicyReview.ps1) | Reviews the default domain password and lockout policy and every fine-grained password policy. | Domain Users for the default policy; reading PSOs needs Domain Admins or a delegated read on the Password Settings Container (otherwise reported as UNKNOWN) |
| [`Get-AdProtectedUsersCoverage.ps1`](best-practice/Get-AdProtectedUsersCoverage.ps1) | Shows which privileged accounts are not in the Protected Users group, and which members of the group should not be there. | Domain Users (read) |
| [`Get-AdRecycleBinStatus.ps1`](best-practice/Get-AdRecycleBinStatus.ps1) | Checks whether the AD Recycle Bin is enabled and how long deleted objects can be restored. | Domain Users (read); counting deleted objects needs rights to list the Deleted Objects container (Domain Admins by default; the count shows UNKNOWN otherwise) |
| [`Get-AdTieringHints.ps1`](best-practice/Get-AdTieringHints.ps1) | Gives practical hints for separating admin tiers: privileged accounts that can be delegated, have SPNs or mailboxes, live next to normal users, and servers that should be treated as tier 0. | Domain Users (read) |

### Inventory

| Script | What it checks | Rights |
|---|---|---|
| [`Get-AdDomainControllerInventory.ps1`](inventory/Get-AdDomainControllerInventory.ps1) | Inventory of every domain controller in the forest: site, IP, operating system and support status, Global Catalog, read-only, FSMO roles. | Domain Users (read) |
| [`Get-AdDomainSummary.ps1`](inventory/Get-AdDomainSummary.ps1) | One-page summary of the domain: levels, schema version, object counts, DCs, sites, trusts, GPOs and Recycle Bin. | Domain Users (read) |
| [`Get-AdGpoInventory.ps1`](inventory/Get-AdGpoInventory.ps1) | Inventory of every Group Policy object: where it is linked, whether it is enabled, its WMI filter, versions and owner, with clean-up verdicts. | Domain Users (read AD and SYSVOL) |
| [`Get-AdOperatingSystemInventory.ps1`](inventory/Get-AdOperatingSystemInventory.ps1) | Counts enabled computer accounts by operating system and flags versions that are out of support or close to it. | Domain Users (read) |
| [`Get-AdOuTree.ps1`](inventory/Get-AdOuTree.ps1) | Shows the OU tree with object counts, linked GPOs, blocked inheritance and accidental-deletion protection. | Domain Users (read) |
| [`Get-AdPrivilegedGroupHistory.ps1`](inventory/Get-AdPrivilegedGroupHistory.ps1) | Shows when members were added to or removed from privileged groups, from AD replication metadata (no audit log needed). | Domain Users (read) |
| [`Get-AdServiceAccountInventory.ps1`](inventory/Get-AdServiceAccountInventory.ps1) | Inventory of managed service accounts (gMSA, sMSA, dMSA) and of user accounts that are used as service accounts. | Domain Users (read) |
| [`Get-AdSiteInventory.ps1`](inventory/Get-AdSiteInventory.ps1) | Inventory of AD sites, their subnets and domain controllers, and every site link with its cost, replication interval and change notification setting. | Domain Users (read) |
| [`Get-AdTrustReport.ps1`](inventory/Get-AdTrustReport.ps1) | Lists every trust of the domain with its direction and type, and checks its security settings. | Domain Users (read) |

### Troubleshooting

| Script | What it checks | Rights |
|---|---|---|
| [`Find-AdAccountLockoutSource.ps1`](troubleshooting/Find-AdAccountLockoutSource.ps1) | Finds which computer keeps locking out an account, from the domain controllers' Security logs. | Event Log Readers on the DCs (or local admin) |
| [`Find-AdDuplicateSpn.ps1`](troubleshooting/Find-AdDuplicateSpn.ps1) | Finds service principal names registered on more than one account, and duplicate user principal names. | Domain Users (read) |
| [`Get-AdComputerDiagnostics.ps1`](troubleshooting/Get-AdComputerDiagnostics.ps1) | Quick diagnosis of a computer account: enabled, machine password age, last logon, operating system support, DNS, reachability, duplicate SPNs, delegation and LAPS. | Domain Users (read) |
| [`Get-AdLogonFailureEvents.ps1`](troubleshooting/Get-AdLogonFailureEvents.ps1) | Collects failed logons from the domain controllers and translates the status codes into plain reasons (wrong password, disabled, expired, clock skew, workstation restriction, ...). | Event Log Readers on the DCs (or local admin) |
| [`Get-AdReplicationFailureExplainer.ps1`](troubleshooting/Get-AdReplicationFailureExplainer.ps1) | Lists current replication failures and explains each error code in plain language with the first things to check. | Domain Users (read) |
| [`Get-AdUserDiagnostics.ps1`](troubleshooting/Get-AdUserDiagnostics.ps1) | Quick diagnosis of a user who cannot sign in: account state, password, lockout per DC, logon restrictions, group count and Kerberos token size. | Domain Users (read) |
| [`Test-AdDnsRegistration.ps1`](troubleshooting/Test-AdDnsRegistration.ps1) | Checks that computers, and especially domain controllers, are correctly registered in DNS. | Domain Users; reading netlogon.dns needs local admin on the DC |
| [`Test-AdSecureChannel.ps1`](troubleshooting/Test-AdSecureChannel.ps1) | Tests the secure channel (trust relationship) between computers and the domain, without repairing anything. | Domain Users for the AD part; local admin on remote computers for nltest |

### Upgrade and migration

| Script | What it checks | Rights |
|---|---|---|
| [`Get-AdSchemaVersion.ps1`](upgrade/Get-AdSchemaVersion.ps1) | Reports the Active Directory schema version (and the Exchange schema version when present) and the Windows Server release it corresponds to. | Domain Users (read) |
| [`Get-AdSysvolMigrationState.ps1`](upgrade/Get-AdSysvolMigrationState.ps1) | Shows whether SYSVOL still replicates with FRS or has fully moved to DFSR (FRS to DFSR migration state). | Domain Users (read); the NTFRS service check needs CIM access to the DCs |
| [`Test-AdDcDemotionReadiness.ps1`](upgrade/Test-AdDcDemotionReadiness.ps1) | Checks what would break if a domain controller were demoted: FSMO roles, last GC or DC in a site, DNS, certificate authority and replication partners that depend on it. | Domain Users (read); the CA and DNS checks are directory and DNS lookups only |
| [`Test-AdFunctionalLevelRaiseReadiness.ps1`](upgrade/Test-AdFunctionalLevelRaiseReadiness.ps1) | Checks whether the domain or forest functional level can safely be raised to a target level. | Domain Users (read) |
| [`Test-AdNewDcReadiness.ps1`](upgrade/Test-AdNewDcReadiness.ps1) | Pre-checks before promoting a new domain controller: functional levels, schema, SYSVOL replication engine, replication health, FSMO reachability and your own group memberships. | Domain Users (read) |

### Recovery

| Script | What it checks | Rights |
|---|---|---|
| [`Get-AdAuthoritativeRestoreReadiness.ps1`](recovery/Get-AdAuthoritativeRestoreReadiness.ps1) | Checklist: could you do an authoritative restore of Active Directory today? | Domain Users for the directory checks; local administrator on the DCs for the DSRM checks |
| [`Get-AdBackupStatus.ps1`](recovery/Get-AdBackupStatus.ps1) | Shows when each Active Directory partition was last backed up, from replication metadata. | Domain Users (read) |
| [`Get-AdDsrmPasswordStatus.ps1`](recovery/Get-AdDsrmPasswordStatus.ps1) | Reminds you when each DC's Directory Services Restore Mode (DSRM) password was last set, and checks that the DSRM account cannot be used to log on to a running DC. | Local administrator on the DCs (Security log and registry) |
| [`Get-AdRecoveryReadiness.ps1`](recovery/Get-AdRecoveryReadiness.ps1) | Forest recovery readiness report: the facts you need on paper before Active Directory is down, with a verdict for each. | Domain Users (read) in every domain of the forest |
| [`Restore-AdDeletedObject.ps1`](recovery/Restore-AdDeletedObject.ps1) | Finds deleted objects in the AD Recycle Bin and, only when asked, restores them. DRY RUN BY DEFAULT: without -Restore nothing is changed. | Listing needs read access to the Deleted Objects container (Domain Admins by default); restoring needs Domain Admins or delegated "Reanimate Tombstones" plus write access to the target OU |

## How the scripts are built

- Comment-based help with the minimum rights in `.NOTES`; `[CmdletBinding()]`; no hard-coded domains or credentials. Use `-Server` to target another domain or DC.
- Shared helpers live in [`common/AdToolkit.Common.ps1`](common/AdToolkit.Common.ps1): verdict objects, the HTML report, registry, service, event log and port checks, and an operating system support table.
- Security facts (event IDs, registry values, attack names) were checked against Microsoft Learn and the original research. Lifecycle dates are built in: confirm them on [Microsoft's lifecycle pages](https://learn.microsoft.com/lifecycle/).

## Testing status

All 69 scripts are parsed, checked with PSScriptAnalyzer using the repository settings, and covered by Pester tests in [`tests/ActiveDirectory.Tests.ps1`](../../tests/ActiveDirectory.Tests.ps1). The tests use stubbed AD cmdlets, registry, event log and command output. They have **not yet been run against a live Active Directory**: test in a lab first, and please report anything that behaves differently on a real domain.

---

Built by the engineers at [Cloudek Hosting](https://www.cloudekhosting.com).
