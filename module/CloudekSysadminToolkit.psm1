# CloudekSysadminToolkit: finds and runs the read-only admin scripts that ship in the Scripts folder.
# The scripts are copied in at build time (build/Build-Module.ps1); the source of truth is scripts/ in the repository.

Set-StrictMode -Version Latest

$script:ScriptRoot = Join-Path $PSScriptRoot 'Scripts'

function Get-CloudekScriptSynopsis {
    param([string]$Path)
    $text = Get-Content -LiteralPath $Path -Raw
    $match = [regex]::Match($text, '(?s)\.SYNOPSIS\s*\r?\n\s*(.+?)\r?\n\s*\r?\n')
    if ($match.Success) { return ($match.Groups[1].Value -replace '\s+', ' ').Trim() }
    return ''
}

function Get-CloudekScript {
    <#
    .SYNOPSIS
        Lists the scripts in the toolkit, with their area and one-line summary.

    .DESCRIPTION
        Read-only. Returns one object per script: Name, Area (for example active-directory or dns-email),
        Synopsis and the full Path, so you can read a script before you run it.

    .PARAMETER Name
        Script name or wildcard, for example Get-*Expiry*. The .ps1 extension is optional.

    .PARAMETER Area
        Folder to list, for example active-directory, azure, dns-email, iis, microsoft-365 or windows-server.

    .EXAMPLE
        Get-CloudekScript -Area dns-email

    .EXAMPLE
        Get-CloudekScript -Name *Certificate*
    #>
    [CmdletBinding()]
    param(
        [Parameter(Position = 0)]
        [string]$Name = '*',

        [string]$Area = '*'
    )

    if (-not (Test-Path -LiteralPath $script:ScriptRoot)) {
        throw "The Scripts folder is missing from the module at $script:ScriptRoot. Reinstall the module."
    }
    $pattern = if ($Name -like '*.ps1') { $Name } else { "$Name.ps1" }
    Get-ChildItem -LiteralPath $script:ScriptRoot -Recurse -Filter '*.ps1' |
        Where-Object { $_.Name -like $pattern -and $_.FullName -notmatch '[\\/](common|tests)[\\/]' } |
        ForEach-Object {
            $relative = $_.FullName.Substring($script:ScriptRoot.Length).TrimStart('\', '/')
            $scriptArea = ($relative -split '[\\/]')[0]
            if ($scriptArea -like $Area) {
                [pscustomobject]@{
                    Name     = $_.BaseName
                    Area     = $scriptArea
                    Synopsis = Get-CloudekScriptSynopsis -Path $_.FullName
                    Path     = $_.FullName
                }
            }
        } | Sort-Object Area, Name
}

function Invoke-CloudekScript {
    <#
    .SYNOPSIS
        Runs one toolkit script by name, passing its parameters through.

    .DESCRIPTION
        Finds the script with Get-CloudekScript and runs it with the parameters you give in -Parameters.
        Read the script first (Get-CloudekScript -Name <name> | Select-Object -ExpandProperty Path) and check its
        own help: Get-Help (Get-CloudekScript <name>).Path -Full.

    .PARAMETER Name
        Exact script name, for example Test-HttpSecurityHeaders.

    .PARAMETER Parameters
        Hashtable of the script's own parameters, for example @{ Url = 'https://www.example.com' }.

    .EXAMPLE
        Invoke-CloudekScript -Name Test-HttpSecurityHeaders -Parameters @{ Url = 'https://www.example.com' }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ValidatePattern('^[A-Za-z0-9-]+$')]
        [string]$Name,

        [hashtable]$Parameters = @{}
    )

    $found = @(Get-CloudekScript -Name $Name | Where-Object Name -EQ $Name)
    if ($found.Count -eq 0) { throw "No toolkit script named '$Name'. Run Get-CloudekScript to list them." }
    if ($found.Count -gt 1) { throw "More than one script is named '$Name': $($found.Path -join ', ')" }
    & $found[0].Path @Parameters
}

Export-ModuleMember -Function Get-CloudekScript, Invoke-CloudekScript
