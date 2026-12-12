# Cloudek Sysadmin Toolkit

**Free, read-only PowerShell scripts and guides for Microsoft 365, Azure, Active Directory and Windows Server admins.**
Built by the engineers at [Cloudek](https://www.cloudekhosting.com), a remote Microsoft 365, Azure and Windows Server engineering team.

![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![PowerShell](https://img.shields.io/badge/PowerShell-5.1%20%7C%207-5391FE.svg)
![Read-only](https://img.shields.io/badge/scripts-read--only-brightgreen.svg)

Every script here **only reads**. Nothing is disabled, deleted or changed. You can point it at an environment, get a report, and decide what to do.

## What is inside

### Windows Server
| Script | What it answers |
|---|---|
| [`Get-ServerEndOfSupport.ps1`](scripts/windows-server/Get-ServerEndOfSupport.ps1) | Which servers are out of support or about to be? (Server 2016 ends 12 Jan 2027) |
| [`Get-PendingRebootAndUptime.ps1`](scripts/windows-server/Get-PendingRebootAndUptime.ps1) | Patched but never rebooted? |
| [`Get-CertificateExpiry.ps1`](scripts/windows-server/Get-CertificateExpiry.ps1) | Which certificates expire soon? |

### IIS
| Script | What it answers |
|---|---|
| [`Get-IisSiteInventory.ps1`](scripts/iis/Get-IisSiteInventory.ps1) | Sites, bindings, app pools and their identities |
| [nemesiis-exposure-check](https://github.com/cloudek-hosting-team/nemesiis-exposure-check) | Exposed to NemesIIS (CVE-2026-142748) or CVE-2026-105519? |

### Active Directory (on-premises)
| Script | What it answers |
|---|---|
| [`Get-StaleAdAccounts.ps1`](scripts/active-directory/Get-StaleAdAccounts.ps1) | Enabled users and computers that have not signed in for N days |
| [`Get-PrivilegedGroupMembers.ps1`](scripts/active-directory/Get-PrivilegedGroupMembers.ps1) | Who is in Domain Admins and other privileged groups? |

### Microsoft 365 (Microsoft Graph)
| Script | What it answers |
|---|---|
| [`Get-MfaRegistrationReport.ps1`](scripts/microsoft-365/Get-MfaRegistrationReport.ps1) | Who has not registered MFA, and are any admins among them? |
| [`Get-AdminRoleAssignments.ps1`](scripts/microsoft-365/Get-AdminRoleAssignments.ps1) | Who holds Global Administrator and other privileged roles? |
| [`Get-LicenseUsageReport.ps1`](scripts/microsoft-365/Get-LicenseUsageReport.ps1) | Which licences are paid for but unused? |

### DNS, email and TLS
| Script | What it answers |
|---|---|
| [`Test-EmailAuthentication.ps1`](scripts/dns-email/Test-EmailAuthentication.ps1) | Are MX, SPF, DMARC and DKIM set up? |
| [`Test-TlsEndpoint.ps1`](scripts/dns-email/Test-TlsEndpoint.ps1) | When does this site's certificate expire? |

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
Microsoft 365 scripts need the Microsoft Graph PowerShell modules (`Install-Module Microsoft.Graph.Reports -Scope CurrentUser`). Active Directory scripts need RSAT.

## Our rules
- **Read-only.** If a script ever needs to change something, it will say so loudly and support `-WhatIf`.
- **Unreachable means unknown, not safe.** Scripts report failures instead of hiding them.
- **No customer data in this repository.** Reports contain names that identify environments: keep them private. `.gitignore` blocks common report files.
- **Honest status.** Each script lists how it was tested. Scripts are syntax-checked and linted in CI. Run them on a test system first.

## Need a hand?
These scripts find problems. Fixing them across a real estate is what we do: Microsoft 365 migrations and security, Azure, Windows Server upgrades and hybrid Active Directory.
**[cloudekhosting.com](https://www.cloudekhosting.com)** | [OpsPilot](https://www.cloudekhosting.com)

## Contributing
Issues and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately: [SECURITY.md](SECURITY.md).

## Licence
[MIT](LICENSE). Provided as is, without warranty. You are responsible for testing in your own environment.
