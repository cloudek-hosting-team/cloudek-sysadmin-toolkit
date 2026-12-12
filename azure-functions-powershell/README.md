# Azure Functions (PowerShell) starter

A small, safe pattern for turning a read-only admin check into an HTTP API with Azure Functions.

**Included:** `EmailAuthCheck` - `GET /api/EmailAuthCheck?domain=contoso.com` returns MX, SPF and DMARC findings as JSON.

## Why this pattern
Admins keep re-running the same checks by hand. Wrapping a check in a function gives you one tested place for the logic, an audit trail in Application Insights, and a building block for dashboards, chatbots and AI assistants.

## Design rules we follow
- **Read-only first.** A function that only reads cannot break a tenant. Add write actions later, behind approval.
- **Validate every input.** Query values are untrusted. This sample rejects anything that is not a valid domain name.
- **No secrets in code.** Use Managed Identity and app settings; give the identity the minimum role.
- **Function-level keys** (`authLevel: function`) so the endpoint is not anonymous. Put it behind your own auth for real use.
- **Bounded runtime.** `functionTimeout` is two minutes.

## Run locally
1. Install Azure Functions Core Tools v4 and PowerShell 7.4.
2. `cd azure-functions-powershell`
3. Create `local.settings.json` (it is git-ignored, never commit it):
   ```json
   { "IsEncrypted": false, "Values": { "AzureWebJobsStorage": "UseDevelopmentStorage=true", "FUNCTIONS_WORKER_RUNTIME": "powershell" } }
   ```
4. `func start`, then open `http://localhost:7071/api/EmailAuthCheck?domain=example.com`

## Deploy notes
- Use a **Windows** Function App plan for `Resolve-DnsName`. On Linux, swap the lookups for DNS-over-HTTPS.
- Pin PowerShell and module versions in `requirements.psd1`.

> Status: written and linted, not yet deployed from this repository. Test it in a non-production subscription first.
