# Contributing

Thanks for helping. A few rules keep the toolkit safe and useful.

## What we accept
- Read-only checks and reports for Microsoft 365, Azure, Active Directory, Windows Server, IIS, DNS and email.
- Guides that help engineers solve real problems safely, including AI-assisted workflows.
- Fixes, clearer help text and better error handling for existing scripts.

## Rules for scripts
1. **Read-only by default.** Anything that changes state needs `-WhatIf`, an explicit switch and a note in the README.
2. Comment-based help: `.SYNOPSIS`, `.DESCRIPTION`, `.PARAMETER`, `.EXAMPLE`, `.NOTES` with a status line saying how it was tested.
3. `Set-StrictMode -Version Latest` and `$ErrorActionPreference = 'Stop'`.
4. Validate input. Report failures as **UNREACHABLE** or **unknown**, never as safe.
5. No secrets, no hard-coded tenant IDs, no real customer, server or user names in code, examples or screenshots.
6. Must pass `Invoke-ScriptAnalyzer -Path . -Recurse -Severity Error,Warning` with no new warnings.

## Pull request checklist
- [ ] Ran on a test system (say which OS and PowerShell version in the PR)
- [ ] Linted with PSScriptAnalyzer
- [ ] Added the script to the README table
- [ ] No customer data in the diff
