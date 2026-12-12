# Solving complex IT problems with AI: a practical method

How an engineer can use an AI assistant on real Microsoft 365, Azure and Windows Server problems without creating new ones.

## The loop
1. **Frame the problem.** One sentence: the symptom, the system, what changed, what you already tried.
2. **Collect evidence read-only.** Logs, event IDs, `Get-` output, sign-in logs, message traces. No changes yet.
3. **Ask the AI for hypotheses, not fixes.** "List the five most likely causes, ranked, and the read-only check that would confirm or rule out each."
4. **Run the checks yourself.** Feed the results back. Repeat until one hypothesis survives.
5. **Plan the fix and the rollback** before touching anything. Ask the AI to review the plan for risks.
6. **Apply in a change window, verify, document.**

## Example prompts that work
- *"Here is the output of `Get-MessageTrace` for a failed delivery. Explain each status and what to check next. Do not suggest changes yet."*
- *"This PowerShell script runs on 200 servers. Review it for anything that writes, deletes or restarts. List each line and why."*
- *"Turn this runbook into a PowerShell script that only reads. Add parameters, input validation and a CSV export."*

## Safety rules (we enforce these in our own tools)
- **Treat AI output as untrusted.** Read every line before running. Test on a lab or a single server first.
- **Never paste secrets, tokens, customer data or full tenant exports into a public AI tool.** Redact first: hostnames, UPNs, IPs, tenant IDs.
- **Read-only by default.** Give assistants and automation read access. Put writes behind a human approval step.
- **Bind the work to one customer and one target.** Never reuse context between customers.
- **Do not claim it works until it has run on the target.** A script that parses is not a script that is correct.
- **Verify facts that matter.** CVE fix builds, licence terms and support dates come from Microsoft's own pages, not from model memory.

## Where AI helps most
| Task | Why it works |
|---|---|
| Reading long logs and error chains | Fast pattern matching across thousands of lines |
| Drafting PowerShell and KQL | Good first draft; you review and test |
| Explaining unfamiliar errors | Quick orientation before you go to the docs |
| Writing runbooks and post-incident notes | Structure and clarity |

## Where it fails
- Invented cmdlet parameters and module names. Always run `Get-Help` or check the docs.
- Confident answers about patch levels and licensing that are out of date.
- Fixes that look right but widen permissions or skip a prerequisite.

## From idea to a safe tool
Prove the check by hand, script it read-only (see the [`scripts/`](../../scripts) folder), then optionally wrap it in an [Azure Function](../../azure-functions-powershell) so an assistant or dashboard can call it. That is the same path [OpsPilot](https://www.cloudekhosting.com) follows: read-only checks, one customer and target per investigation, and a human decides what to change.
