<#
.SYNOPSIS
    Explains failed Entra ID sign-ins in plain English: groups them by error code and says what each
    code means and what to do.

.DESCRIPTION
    Read-only. Two ways to use it:

      Report mode (default) reads failed sign-ins from the Entra ID sign-in log for the last -Hours,
      groups them by AADSTS error code and returns one row per code with the count, the users,
      apps and IP addresses involved, a plain-English meaning and a fix hint.

      Explain mode (-ErrorCode) needs no connection at all: it explains one or more codes a user
      has sent you, for example from a screenshot of an error page.

    Verdicts:
      OK        an interrupt, which is a normal step (for example "MFA required" before the user
                completes MFA); worth a look only if the same user repeats it many times
      WARN      a real failure that someone needs to fix
      CRITICAL  a pattern that looks like an attack: lockouts or bad passwords spread over many
                users, which points to password spraying

.PARAMETER ErrorCode
    Explain these AADSTS codes without connecting to the tenant. "AADSTS" prefixes are accepted.

.PARAMETER Hours
    How far back to read the sign-in log. Default 24. The log keeps 30 days with Entra ID P1/P2.

.PARAMETER UserPrincipalName
    Only read failures for this user.

.PARAMETER MaxEvents
    Stop after this many failed sign-ins. Default 5000. Large tenants may need a smaller window.

.PARAMETER SprayThreshold
    Distinct users with bad-password or lockout errors before the group is CRITICAL. Default 10.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-SignInFailureReport.ps1 -ErrorCode AADSTS53003, 50126
    Explains two codes. No sign-in, no Graph connection.

.EXAMPLE
    .\Get-SignInFailureReport.ps1 -Hours 4 -UserPrincipalName user@contoso.example

.EXAMPLE
    .\Get-SignInFailureReport.ps1 -Hours 48 -HtmlReport .\sign-in-failures.html

.NOTES
    Module: Microsoft.Graph.Reports. Delegated scope: AuditLog.Read.All (least privileged on
    Microsoft Learn for signIns). Role: Reports Reader, Security Reader or Global Reader.
    Reading sign-in logs through Graph needs Microsoft Entra ID P1 or P2.
    The filter on status/errorCode is in common use but is not shown on the Learn page for
    signIn list; if your tenant rejects it, use -UserPrincipalName and a smaller -Hours.
    The code meanings are summarised from the Microsoft Entra authentication error codes page;
    codes not in the table show the FailureReason text that the sign-in log itself gives.
    This reads interactive sign-ins only (the default signIns endpoint).
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
#>
[CmdletBinding(DefaultParameterSetName = 'Report')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Explain')]
    [string[]]$ErrorCode,

    [Parameter(ParameterSetName = 'Report')]
    [ValidateRange(1, 720)]
    [int]$Hours = 24,

    [Parameter(ParameterSetName = 'Report')]
    [ValidatePattern('^[^@\s'']+@[^@\s'']+$')]
    [string]$UserPrincipalName,

    [Parameter(ParameterSetName = 'Report')]
    [ValidateRange(1, 100000)]
    [int]$MaxEvents = 5000,

    [Parameter(ParameterSetName = 'Report')]
    [ValidateRange(2, 10000)]
    [int]$SprayThreshold = 10,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Code -> kind, meaning, fix. Kind: Interrupt (normal step), Credential, Policy, Account, App, Session.
$catalog = @{
    50126  = 'Credential', 'Wrong user name or password.', 'Ask the user to reset the password. Many users from one IP address means password spraying.'
    50053  = 'Credential', 'Account locked by smart lockout, or sign-in from an IP address Microsoft treats as malicious.', 'Wait for the lockout to end; check the IP address. Many users locked at once means an attack.'
    50055  = 'Credential', 'The password has expired.', 'The user must change the password (self-service password reset or the admin centre).'
    50056  = 'Credential', 'No password is stored for the user in the cloud.', 'Check password hash sync or pass-through authentication for this user.'
    50057  = 'Account', 'The account is disabled.', 'Expected for leavers. If the user should work, enable the account (in AD if it is synced).'
    50034  = 'Account', 'The user does not exist in this tenant.', 'Check the sign-in name for typos or an old domain.'
    51004  = 'Account', 'The user account is not in the directory.', 'Check the sign-in name and the tenant the app points to.'
    50020  = 'Account', 'The account is from another tenant or identity provider and is not a guest here.', 'Invite the user as a guest, or have them use the right tenant.'
    90072  = 'Account', 'External user must be added to this tenant before signing in.', 'Invite the user as a guest first.'
    50144  = 'Credential', 'The on-premises AD password has expired.', 'The user must change the password on a domain-joined device or through password writeback.'
    50074  = 'Interrupt', 'MFA is required; the user has not finished it yet.', 'Normal step. Only a concern if the user never completes MFA.'
    50076  = 'Interrupt', 'MFA is required because of policy, location or a configuration change.', 'Normal step. Repeats without success suggest MFA fatigue or a lost device.'
    50079  = 'Interrupt', 'The user must register for MFA.', 'Normal during rollout. Help the user register a method.'
    50072  = 'Interrupt', 'The user must enrol a second factor.', 'Normal during rollout. Help the user register a method.'
    50140  = 'Interrupt', 'The "Stay signed in?" prompt was shown.', 'Normal step. No action.'
    50058  = 'Interrupt', 'Silent sign-in found no session; the app will ask interactively.', 'Normal for single sign-on. No action unless the user cannot sign in at all.'
    50199  = 'Interrupt', 'Extra confirmation prompt for security.', 'Normal step. No action.'
    50125  = 'Interrupt', 'Sign-in interrupted by a password reset or registration prompt.', 'Normal step. No action.'
    500121 = 'Credential', 'MFA failed: denied, timed out or the wrong code was entered.', 'If the user did not start this sign-in, treat the password as known to an attacker and reset it.'
    50158  = 'Policy', 'An external security challenge (third-party MFA or custom control) was not met.', 'Check the external MFA provider or custom control.'
    53000  = 'Policy', 'Conditional Access requires a compliant or managed device.', 'Enrol the device in Intune and fix its compliance, or use a managed device.'
    53001  = 'Policy', 'Conditional Access requires a hybrid-joined device.', 'Use a domain-joined device that is registered in Entra ID.'
    53002  = 'Policy', 'Conditional Access requires an approved client app.', 'Use the approved Microsoft app (for example Outlook mobile).'
    53003  = 'Policy', 'Blocked by a Conditional Access policy.', 'Open the sign-in event, read "Conditional Access" to see which policy blocked it.'
    53004  = 'Policy', 'MFA registration was blocked because the sign-in looked risky.', 'Confirm the user is genuine, then let them register from a trusted location.'
    530032 = 'Policy', 'Blocked by a tenant security policy.', 'Check security defaults and Conditional Access policies for this user.'
    530003 = 'Policy', 'The device must be managed to access this resource.', 'Enrol the device in Intune or use a managed device.'
    50005  = 'Policy', 'The device platform is blocked by Conditional Access.', 'Use a supported platform or review the policy platform condition.'
    50097  = 'Policy', 'Device authentication is required.', 'Check that the device is registered in Entra ID.'
    70044  = 'Session', 'The session expired or failed a sign-in frequency check.', 'The user signs in again. No action unless it loops.'
    50133  = 'Session', 'The session is no longer valid after a password change or expiry.', 'The user signs in again with the new password.'
    50173  = 'Session', 'A fresh sign-in is needed after a password change.', 'The user signs in again with the new password.'
    700082 = 'Session', 'The refresh token expired after a long period of inactivity.', 'The user signs in again.'
    50089  = 'Session', 'The sign-in took too long and the flow token expired.', 'The user starts the sign-in again.'
    81010  = 'Session', 'Seamless single sign-on failed: the Kerberos ticket was invalid or expired.', 'Check the AZUREADSSOACC computer account key and the intranet zone settings.'
    50105  = 'App', 'The user is not assigned to this application, and assignment is required.', 'Assign the user or a group to the enterprise application.'
    65001  = 'App', 'The user or admin has not consented to the application.', 'Review the app, then grant consent if it is approved.'
    90094  = 'App', 'The application needs admin consent.', 'Review the requested permissions, then grant admin consent if approved.'
    700016 = 'App', 'The application was not found in this tenant.', 'Check the app ID and that the app is set up for this tenant.'
    500011 = 'App', 'The resource the app asked for was not found in this tenant.', 'Check the resource URI and that the service is provisioned.'
    50011  = 'App', 'The reply URL does not match the one registered for the app.', 'Fix the redirect URI in the app registration.'
    7000218 = 'App', 'The client sent no secret or certificate for a confidential flow.', 'Check the app credential, or enable public client flows if this is a desktop app.'
}

function ConvertTo-CodeNumber([string]$Text) {
    $digits = $Text -replace '^\s*AADSTS', '' -replace '\D', ''
    if (-not $digits) { throw "'$Text' is not an error code." }
    [int]$digits
}

function Get-CodeExplanation([int]$Code, [string]$FallbackReason) {
    if ($catalog.ContainsKey($Code)) {
        $entry = $catalog[$Code]
        return [pscustomobject]@{ Kind = $entry[0]; Meaning = $entry[1]; Hint = $entry[2] }
    }
    $meaning = if ($FallbackReason) { $FallbackReason } else { 'Not in this script''s table.' }
    [pscustomobject]@{ Kind = 'Other'; Meaning = $meaning; Hint = "Look up AADSTS$Code on Microsoft Learn (Microsoft Entra authentication error codes)." }
}

function Write-Report($Rows, [string]$Title, [string]$Csv, [string]$Html) {
    if ($Csv) { $Rows | Export-Csv -LiteralPath $Csv -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $Csv" }
    if ($Html) {
        $head = "<title>$Title</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>"
        $Rows | ConvertTo-Html -Head $head -PreContent "<h1>$Title</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $Html -Encoding UTF8
        Write-Host "HTML written to $Html"
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Explain') {
    $rows = foreach ($text in $ErrorCode) {
        $code = ConvertTo-CodeNumber $text
        $info = Get-CodeExplanation $code ''
        $status = if ($info.Kind -eq 'Interrupt') { 'OK' } else { 'WARN' }
        [pscustomobject]@{ Status = $status; ErrorCode = $code; Kind = $info.Kind; Meaning = $info.Meaning; Hint = $info.Hint }
    }
    Write-Report $rows 'Sign-in error codes explained' $CsvPath $HtmlReport
    return $rows
}

try { Import-Module Microsoft.Graph.Reports } catch { throw 'Install the module first: Install-Module Microsoft.Graph.Reports -Scope CurrentUser' }
$scopes = @('AuditLog.Read.All')
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

$since = (Get-Date).ToUniversalTime().AddHours(-$Hours).ToString('yyyy-MM-ddTHH:mm:ssZ')
$filter = "createdDateTime ge $since and status/errorCode ne 0"
if ($UserPrincipalName) { $filter += " and userPrincipalName eq '$UserPrincipalName'" }
$events = @(Get-MgAuditLogSignIn -All -Filter $filter | Select-Object -First $MaxEvents)
Write-Host ("Read {0} failed sign-in(s) from the last {1} hour(s){2}." -f $events.Count, $Hours, $(if ($events.Count -ge $MaxEvents) { ' (stopped at -MaxEvents; there may be more)' } else { '' }))

$rows = foreach ($group in ($events | Group-Object { $_.Status.ErrorCode })) {
    $code = [int]$group.Name
    $first = $group.Group[0]
    $info = Get-CodeExplanation $code $first.Status.FailureReason
    $users = @($group.Group | ForEach-Object UserPrincipalName | Sort-Object -Unique)
    $status = 'WARN'
    if ($info.Kind -eq 'Interrupt') { $status = 'OK' }
    if ($code -in 50126, 50053 -and $users.Count -ge $SprayThreshold) { $status = 'CRITICAL' }
    $top = { param($items) ($items | Group-Object | Sort-Object Count -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Name) ($($_.Count))" }) -join '; ' }
    [pscustomobject]@{
        Status    = $status
        ErrorCode = $code
        Kind      = $info.Kind
        Count     = $group.Count
        Users     = $users.Count
        TopUsers  = & $top ($group.Group | ForEach-Object UserPrincipalName)
        TopApps   = & $top ($group.Group | ForEach-Object AppDisplayName)
        TopIPs    = & $top ($group.Group | ForEach-Object IPAddress)
        LastSeen  = ($group.Group | Sort-Object CreatedDateTime -Descending)[0].CreatedDateTime
        Meaning   = $info.Meaning
        Hint      = $info.Hint
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, @{ Expression = 'Count'; Descending = $true })

Write-Report $rows "Sign-in failures, last $Hours hour(s)" $CsvPath $HtmlReport
$rows
