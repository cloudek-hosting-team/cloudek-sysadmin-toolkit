<#
.SYNOPSIS
    Lists SMB shares with their share permissions and folder (NTFS) permissions, and flags shares open to everyone.

.DESCRIPTION
    Read-only. For every non-administrative share (not C$, ADMIN$, IPC$, print$ unless -IncludeSpecial):
      CRITICAL  Everyone, Anonymous Logon, Authenticated Users, Domain Users or Users can change or fully control
                the share AND have write rights on the folder
      WARN      one of those groups has Change/Full on the share, or Modify/Write/FullControl on the folder
                (the effective right is the most restrictive of the two, so one layer may still protect you)
      OK        anything else
    It also shows whether the share requires SMB encryption and whether access-based enumeration is on.
    For protocol settings (SMB1, signing) use Get-SmbSecurityStatus.ps1.

.PARAMETER ComputerName
    File servers to check. Default: this computer. Remote servers use PowerShell remoting (WinRM).

.PARAMETER IncludeSpecial
    Include administrative and special shares.

.PARAMETER CsvPath
    Optional path for a CSV copy of the results.

.PARAMETER HtmlReport
    Optional path for a simple HTML report.

.EXAMPLE
    .\Get-SmbShareAudit.ps1 -ComputerName FS01, FS02 -HtmlReport .\shares.html

.EXAMPLE
    .\Get-SmbShareAudit.ps1 | Where-Object Status -ne 'OK' | Format-List Share, Path, SharePermissions, FolderPermissions, Fix

.NOTES
    Rights: local administrator on the file server (to read share and folder ACLs).
    Uses Get-SmbShare, Get-SmbShareAccess (SmbShare module) and Get-Acl. Group names are matched in English
    and by well-known SID where possible (Everyone S-1-1-0, Authenticated Users S-1-5-11, Anonymous S-1-5-7,
    Users S-1-5-32-545); localized group names other than these may be missed.
    Tested: parsed and linted on macOS. Not tested on Windows yet.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost'),
    [switch]$IncludeSpecial,
    [string]$CsvPath,
    [string]$HtmlReport
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$probe = {
    param([bool]$IncludeSpecial)
    $broadSids = 'S-1-1-0', 'S-1-5-11', 'S-1-5-7', 'S-1-5-32-545'
    function Test-Broad {
        param([string]$Name)
        if ($Name -match '(?i)(^|\\)(Everyone|Authenticated Users|ANONYMOUS LOGON|Domain Users|Users)$') { return $true }
        try {
            $sid = ([Security.Principal.NTAccount]$Name).Translate([Security.Principal.SecurityIdentifier]).Value
            return ($sid -in $broadSids -or $sid -match '-513$')
        } catch { return $false }
    }
    Get-SmbShare | Where-Object { $IncludeSpecial -or (-not $_.Special -and $_.Name -notmatch '^(?i)(print\$|[a-z]\$|admin\$|ipc\$)$') } | ForEach-Object {
        $share = $_
        $access = @(Get-SmbShareAccess -Name $share.Name | Where-Object { $_.AccessControlType -eq 'Allow' })
        $shareBroadWrite = @($access | Where-Object { [string]$_.AccessRight -in 'Full', 'Change' -and (Test-Broad $_.AccountName) })
        $folderText = ''; $folderBroadWrite = @(); $aclError = ''
        if ($share.Path -and (Test-Path -LiteralPath $share.Path)) {
            try {
                $acl = Get-Acl -LiteralPath $share.Path
                $folderText = (($acl.Access | ForEach-Object { "$($_.IdentityReference): $($_.FileSystemRights) ($($_.AccessControlType))" }) -join '; ')
                $folderBroadWrite = @($acl.Access | Where-Object {
                        $_.AccessControlType -eq 'Allow' -and
                        ([string]$_.FileSystemRights -match 'FullControl|Modify|Write' ) -and
                        (Test-Broad ([string]$_.IdentityReference))
                    } | ForEach-Object { "$($_.IdentityReference): $($_.FileSystemRights)" })
            } catch { $aclError = $_.Exception.Message }
        }
        [pscustomobject]@{
            Share            = $share.Name
            Path             = $share.Path
            Encrypt          = [bool]$share.EncryptData
            Abe              = [string]$share.FolderEnumerationMode
            SharePermissions = (($access | ForEach-Object { "$($_.AccountName): $($_.AccessRight)" }) -join '; ')
            ShareBroadWrite  = (($shareBroadWrite | ForEach-Object { "$($_.AccountName): $($_.AccessRight)" }) -join '; ')
            FolderPermissions = $folderText
            FolderBroadWrite = ($folderBroadWrite -join '; ')
            AclError         = $aclError
        }
    }
}

$results = foreach ($computer in $ComputerName) {
    $isLocal = $computer -in @('localhost', '.', $env:COMPUTERNAME)
    try {
        $shares = @(if ($isLocal) { & $probe ([bool]$IncludeSpecial) } else { Invoke-Command -ComputerName $computer -ScriptBlock $probe -ArgumentList ([bool]$IncludeSpecial) -ErrorAction Stop })
    } catch {
        [pscustomobject]@{ Computer = $computer; Share = 'Reachable'; Path = ''; Encrypt = $null; AccessBasedEnumeration = ''; SharePermissions = ''; FolderPermissions = ''; Status = 'UNKNOWN'; Fix = $_.Exception.Message }
        continue
    }
    foreach ($s in $shares) {
        $status = 'OK'; $fix = ''
        if ($s.ShareBroadWrite -and $s.FolderBroadWrite) {
            $status = 'CRITICAL'; $fix = "Broad groups can write through both layers ($($s.ShareBroadWrite) / $($s.FolderBroadWrite)). Replace with a specific group."
        } elseif ($s.ShareBroadWrite -or $s.FolderBroadWrite) {
            $status = 'WARN'; $fix = "Broad write on one layer ($($s.ShareBroadWrite)$($s.FolderBroadWrite)). Tighten it so a future change to the other layer does not open the share."
        } elseif ($s.AclError) {
            $status = 'UNKNOWN'; $fix = "Folder ACL not readable: $($s.AclError)"
        }
        [pscustomobject]@{ Computer = $computer; Share = $s.Share; Path = $s.Path; Encrypt = $s.Encrypt; AccessBasedEnumeration = $s.Abe
            SharePermissions = $s.SharePermissions; FolderPermissions = $s.FolderPermissions; Status = $status; Fix = $fix }
    }
}

$results = @($results)
if ($CsvPath) { $results | Export-Csv -LiteralPath $CsvPath -NoTypeInformation -Encoding UTF8 }
if ($HtmlReport) {
    $results | ConvertTo-Html -Title 'SMB share audit' -PreContent "<h1>SMB share audit</h1><p>Generated $(Get-Date -Format 'yyyy-MM-dd HH:mm')</p>" |
        Set-Content -LiteralPath $HtmlReport -Encoding UTF8
}
$results
