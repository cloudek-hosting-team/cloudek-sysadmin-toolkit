<#
.SYNOPSIS
    Reviews web.config files for common security mistakes: debug on, detailed errors, tracing, plain-text secrets, directory browsing, weak cookies and version headers.

.DESCRIPTION
    Read-only. Finds web.config files under every IIS site (or under -Path) and checks each one. Secrets are never
    printed: the report says where a password or key is, not what it is.
      CRITICAL  connection string or appSetting with an inline password; explicit machineKey validation/decryption
                keys (anyone with the file can forge auth cookies and ViewState)
      WARN      compilation debug="true"; customErrors mode="Off"; httpErrors errorMode="Detailed"; trace enabled;
                directoryBrowse enabled; httpCookies requireSSL not true; forms authentication without requireSSL;
                httpRuntime enableVersionHeader not false; requestFiltering allowDoubleEscaping="true";
                X-Powered-By header not removed
      OK        a file with none of these
    Settings can also be inherited from machine.config or applicationHost.config, which this script does not read;
    a missing setting is only reported where leaving it out is unsafe.

.PARAMETER ComputerName
    IIS servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER Path
    Folders to scan instead of the IIS site folders (for example a deployment package). With -Path the
    -ComputerName is the server that holds that path.

.PARAMETER MaxDepth
    How many folder levels below each site root to search. Default 4.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Test-WebConfigSecurity.ps1 | Where-Object Status -ne 'OK' | Format-Table File, Finding, Status -Wrap

.EXAMPLE
    .\Test-WebConfigSecurity.ps1 -Path D:\Builds\ShopRelease -CsvPath .\webconfig.csv

    Checks a release folder before it is deployed.

.NOTES
    Rights: read access to the site folders (local administrator by default). Site discovery needs the
    WebAdministration module; -Path does not.
    Encrypted sections (configProtectionProvider) are reported as OK because their values are not readable.
    Tested: parsed and linted on macOS and tested against sample web.config files on macOS (pwsh 7.5).
    Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string[]]$Path,
    [ValidateRange(0, 20)]
    [int]$MaxDepth = 4,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([string[]]$Path, [int]$MaxDepth)
    $roots = @()
    if ($Path) { $roots = @($Path | ForEach-Object { [pscustomobject]@{ Site = (Split-Path -Path $_ -Leaf); Root = $_ } }) }
    else {
        Import-Module WebAdministration
        $roots = @(Get-ChildItem IIS:\Sites | ForEach-Object { [pscustomobject]@{ Site = $_.Name; Root = [Environment]::ExpandEnvironmentVariables([string]$_.physicalPath) } })
    }
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r.Root)) { [pscustomobject]@{ Site = $r.Site; File = $r.Root; Finding = 'Folder not found'; Status = 'UNKNOWN'; Fix = 'Check the site physical path.' }; continue }
        $files = @(Get-ChildItem -LiteralPath $r.Root -Filter 'web.config' -File -Recurse -Depth $MaxDepth -ErrorAction SilentlyContinue)
        foreach ($f in $files) {
            $findings = @()
            try {
                [xml]$x = Get-Content -LiteralPath $f.FullName -Raw
            } catch {
                [pscustomobject]@{ Site = $r.Site; File = $f.FullName; Finding = "Not valid XML: $($_.Exception.Message)"; Status = 'WARN'; Fix = 'IIS returns 500.19 for an invalid web.config.' }
                continue
            }
            $sel = { param($xp) @($x.SelectNodes($xp)) }
            foreach ($n in (& $sel '//connectionStrings/add')) {
                $cs = [string]$n.GetAttribute('connectionString')
                if ($cs -match '(?i)(password|pwd)\s*=\s*[^;"\s]') { $findings += @{ F = "Connection string '$($n.GetAttribute('name'))' has an inline password"; S = 'CRITICAL'; X = 'Use Integrated Security with the app pool identity or a gMSA, or encrypt the section (aspnet_regiis -pef connectionStrings).' } }
            }
            foreach ($n in (& $sel '//appSettings/add')) {
                if ([string]$n.GetAttribute('key') -match '(?i)(password|passwd|secret|apikey|api_key|clientsecret|token)' -and [string]$n.GetAttribute('value')) {
                    $findings += @{ F = "appSetting '$($n.GetAttribute('key'))' looks like a secret in clear text"; S = 'CRITICAL'; X = 'Move it to a secret store (Key Vault, DPAPI-protected config) or encrypt the section.' }
                }
            }
            foreach ($n in (& $sel '//machineKey')) {
                $vk = [string]$n.GetAttribute('validationKey'); $dk = [string]$n.GetAttribute('decryptionKey')
                if (($vk -and $vk -notmatch '(?i)autogenerate') -or ($dk -and $dk -notmatch '(?i)autogenerate')) { $findings += @{ F = 'Explicit machineKey keys in the file'; S = 'CRITICAL'; X = 'Treat the keys as leaked if the file was ever shared: generate new ones and encrypt the section (or use AutoGenerate on a single server).' } }
            }
            foreach ($n in (& $sel '//system.web/compilation[@debug]')) { if ($n.GetAttribute('debug') -eq 'true') { $findings += @{ F = 'compilation debug="true"'; S = 'WARN'; X = 'Set debug="false" in production: debug builds are slower and leak detail.' } } }
            foreach ($n in (& $sel '//system.web/customErrors[@mode]')) { if ($n.GetAttribute('mode') -eq 'Off') { $findings += @{ F = 'customErrors mode="Off"'; S = 'WARN'; X = 'Use mode="RemoteOnly" or "On" so stack traces are not shown to visitors.' } } }
            foreach ($n in (& $sel '//system.webServer/httpErrors[@errorMode]')) { if ($n.GetAttribute('errorMode') -eq 'Detailed') { $findings += @{ F = 'httpErrors errorMode="Detailed"'; S = 'WARN'; X = 'Use DetailedLocalOnly or Custom.' } } }
            foreach ($n in (& $sel '//system.web/trace[@enabled]')) { if ($n.GetAttribute('enabled') -eq 'true') { $findings += @{ F = 'ASP.NET trace enabled'; S = 'WARN'; X = 'Disable trace (trace.axd shows requests, headers and session data).' } } }
            foreach ($n in (& $sel '//system.webServer/directoryBrowse[@enabled]')) { if ($n.GetAttribute('enabled') -eq 'true') { $findings += @{ F = 'Directory browsing enabled'; S = 'WARN'; X = 'Disable directoryBrowse unless the folder is meant to be listed.' } } }
            foreach ($n in (& $sel '//system.web/httpCookies')) { if ($n.GetAttribute('requireSSL') -ne 'true') { $findings += @{ F = 'httpCookies requireSSL is not true'; S = 'WARN'; X = 'Set requireSSL="true" (and httpOnlyCookies="true") on HTTPS sites.' } } }
            foreach ($n in (& $sel '//system.web/authentication/forms')) { if ($n.GetAttribute('requireSSL') -ne 'true') { $findings += @{ F = 'Forms authentication cookie without requireSSL'; S = 'WARN'; X = 'Set requireSSL="true" so the auth cookie is never sent over HTTP.' } } }
            $runtime = @(& $sel '//system.web/httpRuntime')
            if ($runtime.Count -and ($runtime | Where-Object { $_.GetAttribute('enableVersionHeader') -ne 'false' })) { $findings += @{ F = 'X-AspNet-Version header enabled'; S = 'WARN'; X = 'Set httpRuntime enableVersionHeader="false".' } }
            foreach ($n in (& $sel '//system.webServer/security/requestFiltering[@allowDoubleEscaping]')) { if ($n.GetAttribute('allowDoubleEscaping') -eq 'true') { $findings += @{ F = 'requestFiltering allowDoubleEscaping="true"'; S = 'WARN'; X = 'Only allow double escaping if the application really needs it (it weakens path filtering).' } } }
            $isRootConfig = ($f.DirectoryName.TrimEnd('\', '/') -eq ([string]$r.Root).TrimEnd('\', '/'))
            $removesPoweredBy = @(& $sel "//system.webServer/httpProtocol/customHeaders/remove[@name='X-Powered-By']").Count -gt 0 -or @(& $sel '//system.webServer/httpProtocol/customHeaders/clear').Count -gt 0
            if ($isRootConfig -and -not $removesPoweredBy) { $findings += @{ F = 'X-Powered-By header not removed here'; S = 'WARN'; X = 'Add <remove name="X-Powered-By" /> under httpProtocol/customHeaders (or remove it server-wide in IIS Manager).' } }

            if (-not $findings.Count) { [pscustomobject]@{ Site = $r.Site; File = $f.FullName; Finding = 'No issues found'; Status = 'OK'; Fix = '' } }
            foreach ($item in $findings) { [pscustomobject]@{ Site = $r.Site; File = $f.FullName; Finding = $item.F; Status = $item.S; Fix = $item.X } }
        }
        if (-not $files.Count) { [pscustomobject]@{ Site = $r.Site; File = $r.Root; Finding = 'No web.config found'; Status = 'OK'; Fix = '' } }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $rows = @(if ($isLocal) { & $probe $Path $MaxDepth } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $Path, $MaxDepth -ErrorAction Stop })
    } catch {
        $rows = @([pscustomobject]@{ Site = ''; File = ''; Finding = "Reachable: $($_.Exception.Message)"; Status = 'UNKNOWN'; Fix = 'Check WinRM; site discovery needs the WebAdministration module, or use -Path.' })
    }
    foreach ($row in $rows) { [pscustomobject]@{ Computer = $computer; Site = $row.Site; File = $row.File; Finding = $row.Finding; Status = $row.Status; Fix = $row.Fix } }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'web.config security review' -PreContent "<h1>web.config security review</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
