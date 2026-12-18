# IIS scripts

Read-only PowerShell checks for IIS web servers. Every script returns objects with a **Status** of `OK`, `WARN`,
`CRITICAL` or `UNKNOWN` and a short **Fix** hint, accepts `-CsvPath` and `-HtmlReport`, and works on remote servers
through PowerShell remoting (`-ComputerName`) without stored credentials. Most need the WebAdministration module
(IIS Management Scripts and Tools) on the IIS server.

**Testing status:** parsed and linted with PSScriptAnalyzer; the log and web.config scripts were also tested against
sample files on macOS. None has been run against a live IIS server yet. Try them on a test server first.

| Script | What it answers |
|---|---|
| [`Get-IisSiteInventory.ps1`](Get-IisSiteInventory.ps1) | Sites, bindings, app pools and their identities |
| [`Get-IisAppPoolHealth.ps1`](Get-IisAppPoolHealth.ps1) | Pool state, identity, recycling settings, crashes, rapid-fail and recycle history |
| [`Get-IisLogErrorSummary.ps1`](Get-IisLogErrorSummary.ps1) | Error rate per site and the top 5xx/4xx URLs with what each substatus means |
| [`Get-IisTlsBindingReport.ps1`](Get-IisTlsBindingReport.ps1) | HTTPS bindings: missing, expired, expiring, mismatched or weak certificates, SNI |
| [`Test-IisConfigDrift.ps1`](Test-IisConfigDrift.ps1) | Config backups, drift against a baseline, between farm members or since the last snapshot |
| [`Test-WebConfigSecurity.ps1`](Test-WebConfigSecurity.ps1) | web.config mistakes: debug, detailed errors, plain-text secrets (never printed), cookies |

`Test-IisConfigDrift.ps1 -CreateBackup` is the only option in this folder that changes anything: it creates a named
configuration backup with `Backup-WebConfiguration`. It supports `-WhatIf` and `-Confirm`, and nothing is created
unless you pass `-CreateBackup`.

For NemesIIS (CVE-2026-142748) exposure checks see the separate
[nemesiis-exposure-check](https://github.com/cloudek-hosting-team/nemesiis-exposure-check) repository.
