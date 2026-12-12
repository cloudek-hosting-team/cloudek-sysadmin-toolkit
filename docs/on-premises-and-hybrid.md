# On-premises and hybrid notes

Many of the hardest problems sit between on-premises Active Directory, Windows Server and Microsoft 365 / Azure.

## Common hybrid problem areas
| Area | What goes wrong | Where to start |
|---|---|---|
| Microsoft Entra Connect sync | Objects not syncing, duplicate attributes, stale accounts | Sync service errors, `Start-ADSyncSyncCycle -PolicyType Delta` (after reading the error) |
| Hybrid Exchange | Mail routing and free/busy failures | Connectors, certificates ([`Get-CertificateExpiry.ps1`](../scripts/windows-server/Get-CertificateExpiry.ps1)) |
| Privileged access | Too many Domain Admins, stale service accounts | [`Get-PrivilegedGroupMembers.ps1`](../scripts/active-directory/Get-PrivilegedGroupMembers.ps1), [`Get-StaleAdAccounts.ps1`](../scripts/active-directory/Get-StaleAdAccounts.ps1) |
| End of support | Windows Server 2016 extended support ends 12 January 2027 | [`Get-ServerEndOfSupport.ps1`](../scripts/windows-server/Get-ServerEndOfSupport.ps1) |
| Patching | Patched but not rebooted | [`Get-PendingRebootAndUptime.ps1`](../scripts/windows-server/Get-PendingRebootAndUptime.ps1) |
| IIS exposure | NemesIIS and path-bypass CVEs | [nemesiis-exposure-check](https://github.com/cloudek-hosting-team/nemesiis-exposure-check) |

## Principles
- Inventory before you change anything.
- A server you cannot reach is **unknown**, not safe.
- Keep reports private. They contain names that identify your environment.
