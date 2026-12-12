# Checklist: reviewing AI-written PowerShell before you run it

Use this on any script from an AI assistant, a forum or a colleague.

**Scope and safety**
- [ ] Does it only read? Search for `Set-`, `Remove-`, `New-`, `Disable-`, `Restart-`, `Stop-`, `Invoke-Expression`, `-Force`, `-Confirm:$false`.
- [ ] Is every target explicit (server list, OU, tenant)? No wildcard that could hit production by accident.
- [ ] Does it support `-WhatIf` if it changes anything?

**Secrets and data**
- [ ] No passwords, tokens or keys in the script. Credentials come from a prompt, Managed Identity or a vault.
- [ ] Output files with user or server names are written somewhere private and excluded from git.

**Correctness**
- [ ] Every cmdlet and parameter exists on your PowerShell version (`Get-Help <cmdlet> -Parameter *`).
- [ ] Error handling: failures are reported as unknown or unreachable, never silently treated as safe.
- [ ] Runs clean under `Set-StrictMode -Version Latest`.
- [ ] Linted with PSScriptAnalyzer: `Invoke-ScriptAnalyzer -Path . -Recurse`.

**Test**
- [ ] Ran on one lab or non-production target first.
- [ ] Compared the result with a second source (GUI, another tool, vendor page).
