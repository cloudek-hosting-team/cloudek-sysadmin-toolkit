# Microsoft 365 scripts

Read-only PowerShell reports for Microsoft 365, Entra ID, Exchange Online, Teams, SharePoint and OneDrive, and Intune admins.
None of these scripts change, disable or delete anything. Each one reads the tenant, gives every finding an **OK**, **WARN** or **CRITICAL** verdict with a one-line fix hint, and returns objects, so you can filter, sort or export the results.

## Start with your question

| If you are asking | Run |
|---|---|
| Why can't this user sign in? | [`Get-SignInFailureReport.ps1`](entra-id/Get-SignInFailureReport.ps1) `-ErrorCode 53003` explains a code with no sign-in at all |
| Which Conditional Access policy blocked them, or would cover them? | [`Test-ConditionalAccessCoverage.ps1`](entra-id/Test-ConditionalAccessCoverage.ps1) |
| Is our Conditional Access missing anything basic? | [`Get-ConditionalAccessGapReport.ps1`](entra-id/Get-ConditionalAccessGapReport.ps1) |
| Was this mailbox taken over? | [`Get-SuspiciousInboxRule.ps1`](exchange-online/Get-SuspiciousInboxRule.ps1), [`Get-RiskyUserSummary.ps1`](entra-id/Get-RiskyUserSummary.ps1), [`Search-M365AuditLog.ps1`](tenant/Search-M365AuditLog.ps1) |
| Did anyone change something dangerous this week? | [`Get-DirectoryAuditHighRiskChange.ps1`](entra-id/Get-DirectoryAuditHighRiskChange.ps1) |
| Did the email arrive? | [`Get-MessageTraceSummary.ps1`](exchange-online/Get-MessageTraceSummary.ps1) |
| Is Microsoft 365 itself having a problem? | [`Get-ServiceHealthDigest.ps1`](tenant/Get-ServiceHealthDigest.ps1) |
| Where are we wasting licences? | [`Get-LicenseWasteReport.ps1`](entra-id/Get-LicenseWasteReport.ps1), [`Get-LicenseUsageReport.ps1`](Get-LicenseUsageReport.ps1) |
| What should we fix first for security? | [`Get-SecureScoreAction.ps1`](tenant/Get-SecureScoreAction.ps1) |

## Entra ID (`entra-id/`)

| Script | What it answers |
|---|---|
| [`Get-InactiveUserReport.ps1`](entra-id/Get-InactiveUserReport.ps1) | Which enabled accounts have not signed in for 90 days, or never? |
| [`Get-WeakAuthMethodReport.ps1`](entra-id/Get-WeakAuthMethodReport.ps1) | Who relies on SMS or voice only, and which admins have no phishing-resistant method? |
| [`Get-SignInFailureReport.ps1`](entra-id/Get-SignInFailureReport.ps1) | What do these sign-in error codes mean, and do they look like password spraying? |
| [`Get-RiskyUserSummary.ps1`](entra-id/Get-RiskyUserSummary.ps1) | Who is flagged at risk, and why? |
| [`Get-ConditionalAccessGapReport.ps1`](entra-id/Get-ConditionalAccessGapReport.ps1) | MFA for all, legacy auth blocked, admins protected, device code flow, emergency access: what is missing? |
| [`Test-ConditionalAccessCoverage.ps1`](entra-id/Test-ConditionalAccessCoverage.ps1) | Which policies apply to this user and app, and why not the others? |
| [`Get-OAuthAppPermissionRisk.ps1`](entra-id/Get-OAuthAppPermissionRisk.ps1) | Which apps can read all mail or files, or write to the directory? |
| [`Get-PrivilegedRoleSchedule.ps1`](entra-id/Get-PrivilegedRoleSchedule.ps1) | Who is a permanent admin, who is only eligible in PIM, and are guests or apps admins? |
| [`Get-ExternalCollaborationSettings.ps1`](entra-id/Get-ExternalCollaborationSettings.ps1) | Who can invite guests, what guests see, user app consent, and SharePoint sharing level |
| [`Get-LicenseAssignmentError.ps1`](entra-id/Get-LicenseAssignmentError.ps1) | Whose licence failed to apply, and why? |
| [`Get-LicenseWasteReport.ps1`](entra-id/Get-LicenseWasteReport.ps1) | Licences on disabled, inactive or guest accounts, and overlapping SKUs |
| [`Get-HybridSyncStatus.ps1`](entra-id/Get-HybridSyncStatus.ps1) | Is directory sync running, and which objects fail to sync? |
| [`Get-DirectoryAuditHighRiskChange.ps1`](entra-id/Get-DirectoryAuditHighRiskChange.ps1) | Role grants, app credentials and consents, Conditional Access and federation changes |

## Exchange Online (`exchange-online/`)

| Script | What it answers |
|---|---|
| [`Get-MailboxQuotaPressure.ps1`](exchange-online/Get-MailboxQuotaPressure.ps1) | Which mailboxes (and archives) are close to full right now? |
| [`Get-InactiveMailboxReport.ps1`](exchange-online/Get-InactiveMailboxReport.ps1) | Which mailboxes has nobody used for months? |
| [`Get-SuspiciousInboxRule.ps1`](exchange-online/Get-SuspiciousInboxRule.ps1) | Which inbox rules hide, delete or forward mail the way attackers do? |
| [`Get-ExternalForwardingControl.ps1`](exchange-online/Get-ExternalForwardingControl.ps1) | Can mail be auto-forwarded to the internet (outbound policy, remote domains, transport rules)? |
| [`Get-MailboxDelegationReport.ps1`](exchange-online/Get-MailboxDelegationReport.ps1) | Who has Full Access, Send As and Send on Behalf? |
| [`Get-SharedMailboxHygiene.ps1`](exchange-online/Get-SharedMailboxHygiene.ps1) | Shared mailboxes with sign-in enabled, no owner, or over 50 GB |
| [`Get-CalendarPermissionReport.ps1`](exchange-online/Get-CalendarPermissionReport.ps1) | Calendar delegates, and calendars shared too widely or published anonymously |
| [`Get-MessageTraceSummary.ps1`](exchange-online/Get-MessageTraceSummary.ps1) | Did the message arrive, and if not, why? (up to 90 days) |
| [`Get-DistributionGroupHealth.ps1`](exchange-online/Get-DistributionGroupHealth.ps1) | Nesting loops, empty and ownerless groups, external members |
| [`Get-EmailAuthByAcceptedDomain.ps1`](exchange-online/Get-EmailAuthByAcceptedDomain.ps1) | MX, SPF, DKIM and DMARC for every accepted domain, tenant DKIM config against DNS |

## Teams, SharePoint and OneDrive, Intune, tenant

| Script | What it answers |
|---|---|
| [`teams/Get-TeamsOwnershipReport.ps1`](teams/Get-TeamsOwnershipReport.ps1) | Teams with no owner, only disabled owners, one owner, no activity, or public with guests |
| [`sharepoint-onedrive/Get-SharePointStorageReport.ps1`](sharepoint-onedrive/Get-SharePointStorageReport.ps1) | Biggest sites or OneDrives, sites near quota, and unused ones |
| [`sharepoint-onedrive/Get-SharingLinkReport.ps1`](sharepoint-onedrive/Get-SharingLinkReport.ps1) | Anyone and organisation links in one site or one OneDrive |
| [`intune/Get-IntuneDeviceCompliance.ps1`](intune/Get-IntuneDeviceCompliance.ps1) | Non-compliant, jailbroken, unencrypted and stale devices |
| [`tenant/Get-SecureScoreAction.ps1`](tenant/Get-SecureScoreAction.ps1) | Secure Score actions with the most points left |
| [`tenant/Get-ServiceHealthDigest.ps1`](tenant/Get-ServiceHealthDigest.ps1) | Open incidents and message centre posts that need action |
| [`tenant/Search-M365AuditLog.ps1`](tenant/Search-M365AuditLog.ps1) | Ready-made unified audit log searches with readable columns |

## Earlier scripts in this folder

[`Get-MfaRegistrationReport.ps1`](Get-MfaRegistrationReport.ps1), [`Get-AdminRoleAssignments.ps1`](Get-AdminRoleAssignments.ps1), [`Get-LicenseUsageReport.ps1`](Get-LicenseUsageReport.ps1), [`Get-ConditionalAccessSummary.ps1`](Get-ConditionalAccessSummary.ps1), [`Get-GuestAccountReport.ps1`](Get-GuestAccountReport.ps1), [`Get-AppCredentialExpiry.ps1`](Get-AppCredentialExpiry.ps1) and [`Get-MailForwardingReport.ps1`](Get-MailForwardingReport.ps1). The new scripts build on these and do not repeat them.

## Before you run them

1. Install the modules you need (PowerShell 7 recommended; Windows PowerShell 5.1 works):
   ```powershell
   Install-Module Microsoft.Graph -Scope CurrentUser
   Install-Module ExchangeOnlineManagement -Scope CurrentUser
   ```
2. Sign in with a read-only role. **Global Reader** covers almost everything here. For audit searches you also need **View-Only Audit Logs**, and for Intune you need an Intune read role.
3. Read the script's help first. `Get-Help .\entra-id\Get-InactiveUserReport.ps1 -Full` shows the Graph scopes, the role, the licence it needs (several need Entra ID P1 or P2) and anything not verified.

The Graph scripts connect with only the scopes they need, and reuse your existing `Connect-MgGraph` session if it already has them. The Exchange scripts reuse an existing `Connect-ExchangeOnline` session. App-only (certificate) sign-in works too: connect first, then run the script.

Every script takes `-CsvPath` and `-HtmlReport` to save a copy. Example:

```powershell
.\entra-id\Get-ConditionalAccessGapReport.ps1 -HtmlReport .\ca-gaps.html
.\exchange-online\Get-SuspiciousInboxRule.ps1 -Mailbox user@contoso.example | Format-Table
```

## Good to know

- **Empty is not clean.** Each script prints how much it checked. If it could not read something, the row says **UNKNOWN**, never OK.
- **Reports contain personal data** (names, addresses, IP addresses). Keep the CSV and HTML files private, and never commit them.
- **Verdicts are a starting point.** A WARN means "look at this", not "this is wrong". Hints tell you where to look first.
- Where Microsoft Learn did not confirm a property or value, the script's `.NOTES` says so.

## How these were tested

Every script parses, passes PSScriptAnalyzer with the repository settings, and has a behaviour test in [`tests/Microsoft365.Tests.ps1`](../../tests/Microsoft365.Tests.ps1) that runs it against stubbed Graph and Exchange cmdlets. Cmdlet names, parameters and Graph object properties were checked against Microsoft Learn and the installed Microsoft Graph PowerShell SDK (2.38) and ExchangeOnlineManagement (3.10) modules.
**None of them has been run against a live tenant yet.** Try them on a test tenant first, and please open an issue if a property or verdict is wrong.

Built by [Cloudek Hosting](https://www.cloudekhosting.com).
