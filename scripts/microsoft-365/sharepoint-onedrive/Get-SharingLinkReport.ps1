<#
.SYNOPSIS
    Lists the sharing links on files and folders in one SharePoint site or one OneDrive: Anyone
    (anonymous) links, organisation-wide links, whether they allow editing, and when they expire.

.DESCRIPTION
    Read-only. Walks the document libraries of one site (-SiteUrl) or one user's OneDrive
    (-UserPrincipalName), and for each item that Microsoft Graph marks as shared reads its
    permissions. Each sharing link becomes one row.

    Verdicts:
      CRITICAL  an Anyone link that allows editing
      WARN      an Anyone link that allows viewing (more so without expiry or password)
      OK        an organisation-wide link, or (with -IncludeSpecificPeople) a specific-people link

    Typical uses: before an employee leaves, after an incident, or when a site owner asks "what
    have we shared?". For a tenant-wide view, use the SharePoint admin centre sharing reports.

.PARAMETER SiteUrl
    Full URL of the site, for example https://contoso.sharepoint.com/sites/Finance.

.PARAMETER UserPrincipalName
    Check this user's OneDrive instead of a site.

.PARAMETER MaxItems
    Stop after visiting this many files and folders. Default 5000.

.PARAMETER IncludeSpecificPeople
    Also return links that work only for named people.

.PARAMETER CsvPath
    Optional path for a CSV copy of the result.

.PARAMETER HtmlReport
    Optional path for a simple HTML copy of the result.

.EXAMPLE
    .\Get-SharingLinkReport.ps1 -SiteUrl https://contoso.sharepoint.com/sites/Finance

.EXAMPLE
    .\Get-SharingLinkReport.ps1 -UserPrincipalName leaver@contoso.example -CsvPath .\leaver-links.csv

.NOTES
    Modules: Microsoft.Graph.Sites, Microsoft.Graph.Files.
    Delegated scopes: Sites.Read.All, Files.Read.All.
    Delegated access only shows what the signed-in admin can open; a SharePoint Administrator is
    not automatically a site member. For full coverage run it with an app registration that has
    the Sites.Read.All application permission (certificate sign-in with Connect-MgGraph), or add
    yourself as a site collection admin first.
    Verified against the installed Graph SDK model: driveItem (Shared, Folder, Name, WebUrl) and
    permission (Link.Scope, Link.Type, ExpirationDateTime, HasPassword). Link scope values are
    anonymous, organization and users. Items not marked as shared are not checked, which keeps the
    walk fast; items under a shared folder inherit its links and are reported at the folder.
    Status: parsed, linted and tested with stubbed Graph cmdlets; not run against a live tenant.
    Output contains file names and URLs: keep it private and never commit it.
#>
[CmdletBinding(DefaultParameterSetName = 'Site')]
param(
    [Parameter(Mandatory, ParameterSetName = 'Site')]
    [ValidatePattern('^https://[^/]+\.sharepoint\.com(/.*)?$')]
    [string]$SiteUrl,

    [Parameter(Mandatory, ParameterSetName = 'OneDrive')]
    [ValidatePattern('^[^@\s'']+@[^@\s'']+$')]
    [string]$UserPrincipalName,

    [ValidateRange(1, 1000000)]
    [int]$MaxItems = 5000,

    [switch]$IncludeSpecificPeople,

    [string]$CsvPath,

    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

foreach ($module in 'Microsoft.Graph.Sites', 'Microsoft.Graph.Files') {
    try { Import-Module $module } catch { throw "Install the module first: Install-Module $module -Scope CurrentUser" }
}
$scopes = 'Sites.Read.All', 'Files.Read.All'
$context = Get-MgContext
if (-not $context -or ($context.AuthType -eq 'Delegated' -and @($scopes | Where-Object { $_ -notin $context.Scopes }).Count)) {
    Connect-MgGraph -Scopes $scopes -NoWelcome | Out-Null
}

if ($PSCmdlet.ParameterSetName -eq 'Site') {
    $uri = [uri]$SiteUrl
    $path = $uri.AbsolutePath.TrimEnd('/')
    $siteId = if ($path) { "$($uri.Host):$path" } else { $uri.Host }
    $site = Get-MgSite -SiteId $siteId
    $drives = @(Get-MgSiteDrive -SiteId $site.Id -All)
    $scopeName = $SiteUrl
} else {
    $drives = @(Get-MgUserDrive -UserId $UserPrincipalName -All)
    $scopeName = "OneDrive of $UserPrincipalName"
}
Write-Host "Walking $($drives.Count) library(ies) in $scopeName."

$visited = 0; $checked = 0
$rows = foreach ($drive in $drives) {
    $root = Get-MgDriveRoot -DriveId $drive.Id
    $queue = [System.Collections.Generic.Queue[object]]::new()
    $queue.Enqueue([pscustomobject]@{ Id = $root.Id; Path = '' })
    while ($queue.Count -and $visited -lt $MaxItems) {
        $folder = $queue.Dequeue()
        foreach ($item in @(Get-MgDriveItemChild -DriveId $drive.Id -DriveItemId $folder.Id -All)) {
            $visited++
            if ($visited -gt $MaxItems) { break }
            $itemPath = "$($folder.Path)/$($item.Name)"
            if ($item.Folder) { $queue.Enqueue([pscustomobject]@{ Id = $item.Id; Path = $itemPath }) }
            if (-not $item.Shared) { continue }
            $checked++
            foreach ($permission in @(Get-MgDriveItemPermission -DriveId $drive.Id -DriveItemId $item.Id -All)) {
                if (-not $permission.Link) { continue }
                $scope = "$($permission.Link.Scope)"
                $type = "$($permission.Link.Type)"
                if ($scope -eq 'users' -and -not $IncludeSpecificPeople) { continue }
                $status = 'OK'; $hint = ''
                if ($scope -eq 'anonymous') {
                    if ($type -eq 'edit') { $status = 'CRITICAL'; $hint = 'Anyone with the link can change or delete this content: replace it with a specific-people link.' }
                    else {
                        $status = 'WARN'
                        $hint = if (-not $permission.ExpirationDateTime -and -not $permission.HasPassword) { 'Anyone link with no expiry or password: add an expiry, or replace it with a specific-people link.' }
                            else { 'Anyone link: confirm the content is meant to be public.' }
                    }
                }
                [pscustomobject]@{
                    Status   = $status
                    Library  = $drive.Name
                    Path     = $itemPath
                    Kind     = $(if ($item.Folder) { 'folder' } else { 'file' })
                    Scope    = $scope
                    Access   = $type
                    Expires  = $permission.ExpirationDateTime
                    Password = [bool]$permission.HasPassword
                    WebUrl   = $item.WebUrl
                    Hint     = $hint
                }
            }
        }
    }
}
$rows = @($rows | Sort-Object @{ Expression = { @('CRITICAL', 'WARN', 'OK').IndexOf($_.Status) } }, Library, Path)

if ($visited -ge $MaxItems) { Write-Warning "Stopped after $MaxItems items: raise -MaxItems to walk the rest." }
Write-Host ("Visited {0} item(s), {1} shared: {2} CRITICAL, {3} WARN, {4} other link(s)." -f [math]::Min($visited, $MaxItems), $checked,
    @($rows | Where-Object Status -eq 'CRITICAL').Count, @($rows | Where-Object Status -eq 'WARN').Count, @($rows | Where-Object Status -eq 'OK').Count)

if ($CsvPath) { $rows | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8; Write-Host "CSV written to $CsvPath (private: contains file names)" }
if ($HtmlReport) {
    $head = '<title>Sharing links</title><style>body{font-family:Segoe UI,Arial,sans-serif}table{border-collapse:collapse}td,th{border:1px solid #ccc;padding:4px 8px}</style>'
    $rows | ConvertTo-Html -Head $head -PreContent "<h1>Sharing links</h1><p>Read-only report, $(Get-Date -Format u).</p>" | Set-Content -LiteralPath $HtmlReport -Encoding UTF8
    Write-Host "HTML written to $HtmlReport"
}
$rows
