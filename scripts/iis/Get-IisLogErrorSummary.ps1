<#
.SYNOPSIS
    Summarises IIS W3C logs: error rate per site and the top URLs returning 5xx and 4xx errors, with what each status and substatus usually means.

.DESCRIPTION
    Read-only. Reads IIS W3C log files from the last -Days (from each site's log folder, or from -LogPath for logs
    copied elsewhere), reads the #Fields header of each file so any field order works, and returns:
      - one Summary row per site: requests, 5xx and 4xx counts and rates, slowest average URL
      - one row per status.substatus and URL for the top -Top errors, with count, average time-taken and meaning
    Verdicts:
      CRITICAL  a site with a 5xx rate of 5 percent or more, or a URL with 503 errors (pool down or overloaded)
      WARN      a site with a 5xx rate of 1 percent or more; any 5xx URL; 401/403 bursts above -AuthBurst
                (password spraying or a broken client)
      OK        other 4xx rows (normal background noise from scanners and old links)
    Files are opened with shared read, so the log IIS is writing to right now can be read too.

.PARAMETER ComputerName
    IIS servers to read. Default: this computer. Remote servers use PowerShell remoting (WinRM); only the summary
    comes back over the network, not the log lines.

.PARAMETER LogPath
    Folder or file(s) to read instead of discovering the site log folders, for example a copy of W3SVC1.
    With -LogPath the -ComputerName is the server that holds that path.

.PARAMETER Days
    Only read files written in the last days. Default 1.

.PARAMETER Top
    How many error rows to return per site. Default 20.

.PARAMETER AuthBurst
    Number of 401/403 responses to one URL that gives WARN. Default 200.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-IisLogErrorSummary.ps1 | Format-Table Site, Code, Url, Count, AvgMs, Status, Meaning -Wrap

.EXAMPLE
    .\Get-IisLogErrorSummary.ps1 -LogPath D:\Copies\W3SVC2 -Days 7 -HtmlReport .\iis-errors.html

.NOTES
    Rights: read access to the log folder (local administrator by default). Discovery of site log folders needs the
    WebAdministration module; -LogPath does not. Only W3C format logs are supported (the IIS default).
    Meanings of status and substatus codes follow Microsoft's "HTTP status code in IIS" article; they were not
    re-verified on Microsoft Learn for this release (unverified). Win32 status 64 and 1236 usually mean the client
    went away, not a server fault.
    Large logs take time: roughly a minute per few GB.
    Tested: parsed and linted on macOS and tested against a sample W3C log on macOS (pwsh 7.5). Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [string[]]$LogPath,
    [ValidateRange(1, 3650)]
    [int]$Days = 1,
    [ValidateRange(1, 1000)]
    [int]$Top = 20,
    [ValidateRange(1, 1000000)]
    [int]$AuthBurst = 200,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([string[]]$LogPath, [int]$Days)
    $sources = @()
    if ($LogPath) {
        foreach ($p in $LogPath) { $sources += [pscustomobject]@{ Site = (Split-Path -Path $p -Leaf); Path = $p } }
    } else {
        Import-Module WebAdministration
        foreach ($site in Get-ChildItem IIS:\Sites) {
            $dir = [Environment]::ExpandEnvironmentVariables([string]$site.logFile.directory)
            $sources += [pscustomobject]@{ Site = $site.Name; Path = (Join-Path $dir "W3SVC$($site.id)") }
        }
    }
    $since = (Get-Date).AddDays(-$Days)
    foreach ($src in $sources) {
        if (-not (Test-Path -LiteralPath $src.Path)) {
            [pscustomobject]@{ Site = $src.Site; Missing = $src.Path; Total = 0; Groups = @() }
            continue
        }
        $files = @(Get-ChildItem -LiteralPath $src.Path -File -Recurse -Include '*.log' -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since })
        if (-not $files.Count -and (Test-Path -LiteralPath $src.Path -PathType Leaf)) { $files = @(Get-Item -LiteralPath $src.Path) }
        $total = 0
        $groups = @{}
        foreach ($file in $files) {
            $fields = @{}
            $stream = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
            $reader = New-Object IO.StreamReader($stream)
            try {
                while ($null -ne ($line = $reader.ReadLine())) {
                    if ($line.StartsWith('#')) {
                        if ($line.StartsWith('#Fields:')) {
                            $fields = @{}
                            $names = $line.Substring(8).Trim() -split ' '
                            for ($i = 0; $i -lt $names.Count; $i++) { $fields[$names[$i]] = $i }
                        }
                        continue
                    }
                    if (-not $fields.ContainsKey('sc-status')) { continue }
                    $parts = $line -split ' '
                    $total++
                    $code = $parts[$fields['sc-status']]
                    if ($code -notmatch '^[45]') { continue }
                    $sub = if ($fields.ContainsKey('sc-substatus')) { $parts[$fields['sc-substatus']] } else { '0' }
                    $win32 = if ($fields.ContainsKey('sc-win32-status')) { $parts[$fields['sc-win32-status']] } else { '' }
                    $url = if ($fields.ContainsKey('cs-uri-stem')) { $parts[$fields['cs-uri-stem']] } else { '' }
                    $taken = if ($fields.ContainsKey('time-taken')) { [double]$parts[$fields['time-taken']] } else { 0 }
                    $key = "$code.$sub|$url"
                    if (-not $groups.ContainsKey($key)) { $groups[$key] = @{ Count = 0; Time = 0.0; Win32 = @{} } }
                    $g = $groups[$key]
                    $g.Count++
                    $g.Time += $taken
                    if ($win32 -and $win32 -ne '0') { $g.Win32[$win32] = 1 + [int]$g.Win32[$win32] }
                }
            } finally {
                $reader.Dispose()
                $stream.Dispose()
            }
        }
        [pscustomobject]@{
            Site    = $src.Site
            Missing = ''
            Total   = $total
            Groups  = @($groups.GetEnumerator() | ForEach-Object {
                    $code, $url = $_.Key -split '\|', 2
                    [pscustomobject]@{ Code = $code; Url = $url; Count = $_.Value.Count; AvgMs = [math]::Round($_.Value.Time / [math]::Max(1, $_.Value.Count), 0)
                        Win32 = (($_.Value.Win32.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 3 | ForEach-Object { "$($_.Key) x$($_.Value)" }) -join ', ') }
                })
        }
    }
}

$meanings = @{
    '400'    = 'Bad request: malformed request, often a scanner or a broken client.'
    '401.1'  = 'Logon failed: wrong user name or password.'
    '401.2'  = 'Logon failed because of server configuration (no matching authentication method). Usually the first leg of a Negotiate/NTLM handshake and normal in small numbers.'
    '401.3'  = 'Denied by the NTFS permissions on the file or folder.'
    '403.14' = 'Directory listing denied (no default document).'
    '403.18' = 'Cannot run the URL in this application pool.'
    '404.0'  = 'Not found.'
    '404.7'  = 'File extension denied by request filtering.'
    '404.11' = 'Request contained a double-escape sequence (request filtering).'
    '404.13' = 'Request body too large (request filtering maxAllowedContentLength).'
    '404.15' = 'Query string too long (request filtering).'
    '405.0'  = 'HTTP method not allowed for this handler.'
    '500.0'  = 'Application error: the application threw an exception. Check the application log and Event Viewer.'
    '500.19' = 'Configuration data is invalid: a bad web.config or a module/section that is not installed.'
    '500.21' = 'Handler module not recognised: often ASP.NET not installed or not registered.'
    '500.30' = 'ASP.NET Core app failed to start. Check stdout logs and the Application event log.'
    '502.3'  = 'Bad gateway: the backend (ASP.NET Core, ARR, FastCGI) timed out or failed.'
    '502.5'  = 'ASP.NET Core process failed to start (older hosting module).'
    '503.0'  = 'Application pool unavailable: stopped or disabled by rapid-fail protection. Run Get-IisAppPoolHealth.ps1.'
    '503.2'  = 'Concurrent request limit reached.'
    '504.0'  = 'Gateway timeout from a proxy or backend.'
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $sites = @(if ($isLocal) { & $probe $LogPath $Days } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList $LogPath, $Days -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Site = ''; Row = 'Reachable'; Code = ''; Url = ''; Count = $null; AvgMs = $null; Win32 = ''; Status = 'UNKNOWN'; Meaning = $_.Exception.Message; Fix = 'Check WinRM and that IIS management tools are installed, or use -LogPath.' }
        continue
    }
    foreach ($s in $sites) {
        if ($s.Missing) {
            [pscustomobject]@{ Computer = $computer; Site = $s.Site; Row = 'Summary'; Code = ''; Url = $s.Missing; Count = 0; AvgMs = $null; Win32 = ''; Status = 'UNKNOWN'; Meaning = 'Log folder not found.'; Fix = 'Check logging is enabled for the site and the folder path.' }
            continue
        }
        $groups = @($s.Groups)
        $fiveXX = ($groups | Where-Object { $_.Code -like '5*' } | Measure-Object -Property Count -Sum).Sum
        $fourXX = ($groups | Where-Object { $_.Code -like '4*' } | Measure-Object -Property Count -Sum).Sum
        if ($null -eq $fiveXX) { $fiveXX = 0 }
        if ($null -eq $fourXX) { $fourXX = 0 }
        $rate5 = if ($s.Total) { [math]::Round(100 * $fiveXX / $s.Total, 2) } else { 0 }
        $rate4 = if ($s.Total) { [math]::Round(100 * $fourXX / $s.Total, 2) } else { 0 }
        $status = if ($rate5 -ge 5) { 'CRITICAL' } elseif ($rate5 -ge 1) { 'WARN' } else { 'OK' }
        [pscustomobject]@{ Computer = $computer; Site = $s.Site; Row = 'Summary'; Code = ''; Url = "$($s.Total) requests in $Days day(s)"; Count = $s.Total; AvgMs = $null; Win32 = ''; Status = $status
            Meaning = "5xx: $fiveXX ($rate5%), 4xx: $fourXX ($rate4%)"; Fix = if ($status -ne 'OK') { 'Server errors are above normal. Start with the top 5xx rows below.' } elseif ($s.Total -eq 0) { 'No requests logged in this period.' } else { '' } }

        $groups | Sort-Object @{ e = { if ($_.Code -like '5*') { 0 } else { 1 } } }, @{ e = 'Count'; Descending = $true } | Select-Object -First $Top | ForEach-Object {
            $main = ($_.Code -split '\.')[0]
            $meaning = if ($meanings.ContainsKey($_.Code)) { $meanings[$_.Code] } elseif ($meanings.ContainsKey("$main.0")) { $meanings["$main.0"] } elseif ($meanings.ContainsKey($main)) { $meanings[$main] } else { 'See "HTTP status code in IIS" on Microsoft Learn.' }
            $rowStatus = 'OK'; $fix = ''
            if ($main -eq '503') { $rowStatus = 'CRITICAL'; $fix = 'Pool down or overloaded: check the app pool and the HTTPERR log (C:\Windows\System32\LogFiles\HTTPERR).' }
            elseif ($main -like '5*') { $rowStatus = 'WARN'; $fix = 'Reproduce with Failed Request Tracing for this URL and status code.' }
            elseif ($main -in '401', '403' -and $_.Count -ge $AuthBurst -and $_.Code -ne '401.2') { $rowStatus = 'WARN'; $fix = 'Many authentication failures on one URL: check for password spraying (c-ip in the logs) or a misconfigured client.' }
            [pscustomobject]@{ Computer = $computer; Site = $s.Site; Row = 'Error'; Code = $_.Code; Url = $_.Url; Count = $_.Count; AvgMs = $_.AvgMs; Win32 = $_.Win32; Status = $rowStatus; Meaning = $meaning; Fix = $fix }
        }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'IIS log error summary' -PreContent "<h1>IIS log error summary (last $Days day(s))</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
