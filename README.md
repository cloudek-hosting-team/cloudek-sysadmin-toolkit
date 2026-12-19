# Cloudek Sysadmin Toolkit

**Free, read-only PowerShell scripts and guides for Microsoft 365, Azure, Active Directory and Windows Server admins.**
Built by the engineers at [Cloudek Hosting](https://www.cloudekhosting.com), a remote Microsoft 365, Azure and Windows Server engineering team.

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE.svg)
![Read-only](https://img.shields.io/badge/scripts-read--only-brightgreen.svg)
[![Checks](https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit/actions/workflows/lint.yml/badge.svg)](https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit/actions/workflows/lint.yml)

**160+ scripts.** Every script reads by default: nothing is disabled, deleted or changed unless you ask. Two scripts can make a change when you add a switch, and both support `-WhatIf`: `Restore-AdDeletedObject.ps1 -Restore` and `Test-IisConfigDrift.ps1 -CreateBackup`. Most scripts give each finding an OK, WARN or CRITICAL verdict with a short fix hint, and can write `-CsvPath` and `-HtmlReport` files.

## Start with your problem
| If you are asking | Run |
|---|---|
| Could someone be reading our mail? | [`Get-MailForwardingReport.ps1`](scripts/microsoft-365/Get-MailForwardingReport.ps1) |
| Why did that integration suddenly stop? | [`Get-AppCredentialExpiry.ps1`](scripts/microsoft-365/Get-AppCredentialExpiry.ps1) |
| Are we ready if Active Directory is attacked? | [`Get-AdRecoveryReadiness.ps1`](scripts/active-directory/recovery/Get-AdRecoveryReadiness.ps1) |
| Who still has access that should not? | [`Get-GuestAccountReport.ps1`](scripts/microsoft-365/Get-GuestAccountReport.ps1), [`Get-LocalAdministrators.ps1`](scripts/windows-server/Get-LocalAdministrators.ps1) |
| How healthy is Active Directory overall? | [`Invoke-AdHealthCheck.ps1`](scripts/active-directory/Invoke-AdHealthCheck.ps1) (one HTML report) |
| What needs upgrading before support ends? | [`Get-ServerEndOfSupport.ps1`](scripts/windows-server/Get-ServerEndOfSupport.ps1) |

## What is inside

| Area | Scripts | Full list |
|---|---|---|
| Active Directory: health, security, best practice, inventory, troubleshooting, upgrade, recovery | 69 | [scripts/active-directory](scripts/active-directory/README.md) |
| Microsoft 365: Entra ID, Exchange Online, Teams, SharePoint, Intune | 37 | [scripts/microsoft-365](scripts/microsoft-365/README.md) |
| Windows Server: health, patching, upgrade, security, backup | 29 | [scripts/windows-server](scripts/windows-server/README.md) |
| IIS: app pools, logs, TLS bindings, config drift | 6 | [scripts/iis](scripts/iis/README.md) |
| Azure: inventory, cost, backup, network and security | 24 | [scripts/azure](scripts/azure/README.md) |
| DNS, email and TLS | 3 | below |

Looking for checks for critical, actively exploited CVEs? See [critical-cve-checks](https://github.com/cloudek-hosting-team/critical-cve-checks).

A few highlights from each area:

### Windows Server (more in [scripts/windows-server](scripts/windows-server/README.md))
| Script | What it answers |
|---|---|
| [`Get-ServerEndOfSupport.ps1`](scripts/windows-server/Get-ServerEndOfSupport.ps1) | Which servers are out of support or about to be? (Server 2016 ends 12 Jan 2027) |
| [`Get-PendingRebootAndUptime.ps1`](scripts/windows-server/Get-PendingRebootAndUptime.ps1) | Patched but never rebooted? |
| [`Get-CertificateExpiry.ps1`](scripts/windows-server/Get-CertificateExpiry.ps1) | Which certificates expire soon? |
| [`Get-SmbSecurityStatus.ps1`](scripts/windows-server/Get-SmbSecurityStatus.ps1) | Is SMB1 still on, and is signing required? |
| [`Get-LocalAdministrators.ps1`](scripts/windows-server/Get-LocalAdministrators.ps1) | Who is a local administrator on each server? |
| [`Get-DiskSpaceReport.ps1`](scripts/windows-server/Get-DiskSpaceReport.ps1) | Which disks are running out of space? |

### IIS (more in [scripts/iis](scripts/iis/README.md))
| Script | What it answers |
|---|---|
| [`Get-IisSiteInventory.ps1`](scripts/iis/Get-IisSiteInventory.ps1) | Sites, bindings, app pools and their identities |
| [nemesiis-exposure-check](https://github.com/cloudek-hosting-team/nemesiis-exposure-check) | Exposed to NemesIIS (CVE-2026-142748) or CVE-2026-105519? |

### Active Directory (more in [scripts/active-directory](scripts/active-directory/README.md))
| Script | What it answers |
|---|---|
| [`Get-StaleAdAccounts.ps1`](scripts/active-directory/security/Get-StaleAdAccounts.ps1) | Enabled users and computers that have not signed in for N days |
| [`Get-PrivilegedGroupMembers.ps1`](scripts/active-directory/security/Get-PrivilegedGroupMembers.ps1) | Who is in Domain Admins and other privileged groups? |
| [`Get-AdRecoveryReadiness.ps1`](scripts/active-directory/recovery/Get-AdRecoveryReadiness.ps1) | What should be written down before a forest recovery? |
| [`Get-SpnServiceAccounts.ps1`](scripts/active-directory/security/Get-SpnServiceAccounts.ps1) | Which service accounts are exposed to Kerberoasting? |

### Microsoft 365 (more in [scripts/microsoft-365](scripts/microsoft-365/README.md))
| Script | What it answers |
|---|---|
| [`Get-MfaRegistrationReport.ps1`](scripts/microsoft-365/Get-MfaRegistrationReport.ps1) | Who has not registered MFA, and are any admins among them? |
| [`Get-AdminRoleAssignments.ps1`](scripts/microsoft-365/Get-AdminRoleAssignments.ps1) | Who holds Global Administrator and other privileged roles? |
| [`Get-LicenseUsageReport.ps1`](scripts/microsoft-365/Get-LicenseUsageReport.ps1) | Which licences are paid for but unused? |
| [`Get-ConditionalAccessSummary.ps1`](scripts/microsoft-365/Get-ConditionalAccessSummary.ps1) | Which policies are enforced, and who is excluded? |
| [`Get-GuestAccountReport.ps1`](scripts/microsoft-365/Get-GuestAccountReport.ps1) | Which guests never accepted or stopped signing in? |
| [`Get-AppCredentialExpiry.ps1`](scripts/microsoft-365/Get-AppCredentialExpiry.ps1) | Which app secrets and certificates are about to expire? |
| [`Get-MailForwardingReport.ps1`](scripts/microsoft-365/Get-MailForwardingReport.ps1) | Which mailboxes or rules forward mail? |

### Azure (full list in [scripts/azure](scripts/azure/README.md))
Read-only reports with the Reader role: resource inventory and tags, orphaned resources, cost by resource group, VMs without backup, NSG rules open to the internet, storage and Key Vault settings, Defender secure score and more.

### DNS, email and TLS
| Script | What it answers |
|---|---|
| [`Test-EmailAuthentication.ps1`](scripts/dns-email/Test-EmailAuthentication.ps1) | Are MX, SPF, DMARC and DKIM set up? |
| [`Test-TlsEndpoint.ps1`](scripts/dns-email/Test-TlsEndpoint.ps1) | When does this site's certificate expire? |
| [`Test-HttpSecurityHeaders.ps1`](scripts/dns-email/Test-HttpSecurityHeaders.ps1) | Which security headers does a web page send? |

Prefer a browser? Try the free [Email Health Check](https://www.cloudekhosting.com/tools/email-health-check.html).

## Solving complex problems with AI and automation
- [Solving IT problems with AI: a practical method](docs/ai-assisted/solving-it-problems-with-ai.md)
- [Checklist: reviewing AI-written PowerShell before you run it](docs/ai-assisted/powershell-code-review-checklist.md)
- [Incident runbook template](docs/ai-assisted/incident-runbook-template.md)
- [Azure Functions (PowerShell) starter](azure-functions-powershell): turn a read-only check into an HTTP API
- [On-premises and hybrid notes](docs/on-premises-and-hybrid.md)

## Quick start
```powershell
git clone https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit.git
cd cloudek-sysadmin-toolkit
Get-Help .\scripts\windows-server\Get-ServerEndOfSupport.ps1 -Full
.\scripts\windows-server\Get-ServerEndOfSupport.ps1
```
Each script's help (`Get-Help`) lists the module and permissions it needs: Microsoft Graph or Exchange Online modules for Microsoft 365, RSAT for Active Directory.

### Or install the module (PowerShell Gallery)
Live on the PowerShell Gallery: https://www.powershellgallery.com/packages/CloudekSysadminToolkit
```powershell
Install-Module CloudekSysadminToolkit -Scope CurrentUser
Get-CloudekScript -Area dns-email            # list scripts with a one-line summary
Invoke-CloudekScript -Name Test-HttpSecurityHeaders -Parameters @{ Url = 'https://www.example.com' }
```
The module ships the same scripts as this repository. Read a script before you run it: `(Get-CloudekScript <name>).Path`.

## If Windows blocks a script

The scripts are not code-signed. Windows can still stop an unsigned script in two common ways:

- **"File ... cannot be loaded. The file is not digitally signed."** This usually means the file came from a browser download or a ZIP and carries a "Mark of the Web", while your execution policy is `RemoteSigned`. Read the script first, then remove the mark from that file only: `Unblock-File .\script.ps1`. For a whole folder you have already read: `Get-ChildItem -Recurse -Filter *.ps1 | Unblock-File`.
- **You only want to run it once.** Start a session with a policy that applies to that process only, and nothing else on the machine changes: `powershell -ExecutionPolicy Bypass -File .\script.ps1`.

Files that arrive through `git clone` or `Install-Module` do not carry the mark, so the first case rarely appears there. If your organisation enforces the `AllSigned` policy, unsigned scripts will not run at all. In that case, sign your own reviewed copy with your internal code-signing certificate. Do not lower the policy for the whole machine just to run a script.

## Our rules
- **Read-only.** If a script ever needs to change something, it will say so loudly and support `-WhatIf`.
- **Unreachable means unknown, not safe.** Scripts report failures instead of hiding them.
- **No customer data in this repository.** Reports contain names that identify environments: keep them private. `.gitignore` blocks common report files.
- **Honest status.** Each script's help says how it was tested. CI checks syntax, lints and runs behaviour tests with stubbed cmdlets, which is not the same as a run against your environment. Try a script on a test system first.

## Need a hand?
These scripts find problems. Fixing them across a real estate is what we do: Microsoft 365 migrations and security, Azure, Windows Server upgrades and hybrid Active Directory.
**[cloudekhosting.com](https://www.cloudekhosting.com)** | [OpsPilot](https://www.cloudekhosting.com)

## Contributing
Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## Licence
[MIT](LICENSE). Provided as is, without warranty. You are responsible for testing in your own environment.
