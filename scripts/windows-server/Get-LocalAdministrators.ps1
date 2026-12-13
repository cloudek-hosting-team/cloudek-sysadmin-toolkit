<#
.SYNOPSIS
    Lists the members of the local Administrators group on one or more servers.

.DESCRIPTION
    Read-only. Finds the group by its well-known SID, so it works on any Windows display language.
    Servers that cannot be read are reported as UNREACHABLE.

.PARAMETER ComputerName
    Servers to check. Default: this computer.

.EXAMPLE
    .\Get-LocalAdministrators.ps1 -ComputerName APP01, APP02 | Export-Csv .\local-admins.csv -NoTypeInformation

.NOTES
    Needs administrator rights; remote checks use PowerShell remoting.
    The output names accounts: keep it private.
    Status: linted and tested with stubbed cmdlets; not yet run against a live server.
#>
[CmdletBinding()]
param(
    [ValidateNotNullOrEmpty()]
    [string[]]$ComputerName = @('localhost')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$read = { Get-LocalGroupMember -SID 'S-1-5-32-544' }

foreach ($computer in $ComputerName) {
    try {
        $members = if ($computer -eq 'localhost') { & $read } else { Invoke-Command -ComputerName $computer -ScriptBlock $read }
        foreach ($member in @($members)) {
            [pscustomobject]@{ Computer = $computer; Member = $member.Name; Type = "$($member.ObjectClass)"; Source = "$($member.PrincipalSource)"; Status = 'OK' }
        }
    } catch {
        [pscustomobject]@{ Computer = $computer; Member = $null; Type = $null; Source = $null; Status = "UNREACHABLE: $($_.Exception.Message)" }
    }
}
