@{
    RootModule           = 'CloudekSysadminToolkit.psm1'
    ModuleVersion        = '0.1.1'
    GUID                 = 'f1818bcd-de9b-4a68-a8dd-636fdacbd940'
    Author               = 'Cloudek Hosting'
    CompanyName          = 'Cloudek Hosting'
    Copyright            = '(c) Cloudek Hosting. MIT licence.'
    Description          = 'Read-only PowerShell checks for Active Directory, Microsoft 365, Azure, Windows Server, IIS, DNS and email: health, inventory, security baseline, upgrade and recovery checks. Get-CloudekScript lists them; Invoke-CloudekScript runs one. Guides: https://www.cloudekhosting.com/tools.html'
    PowerShellVersion    = '5.1'
    CompatiblePSEditions = @('Desktop', 'Core')
    FunctionsToExport    = @('Get-CloudekScript', 'Invoke-CloudekScript')
    CmdletsToExport      = @()
    VariablesToExport    = @()
    AliasesToExport      = @()
    PrivateData          = @{
        PSData = @{
            Tags         = @('ActiveDirectory', 'Microsoft365', 'EntraID', 'Azure', 'WindowsServer', 'IIS', 'DNS', 'Email',
                'DMARC', 'Security', 'Audit', 'Inventory', 'HealthCheck', 'Windows', 'PSEdition_Desktop', 'PSEdition_Core')
            LicenseUri   = 'https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit/blob/main/LICENSE'
            ProjectUri   = 'https://www.cloudekhosting.com/tools.html'
            ReleaseNotes = '0.1.1: project site and source links updated. Source and release history: https://github.com/cloudek-hosting-team/cloudek-sysadmin-toolkit/releases. The scripts are read-only and tested against stubbed cmdlets; try them in a lab first.'
        }
    }
    HelpInfoURI          = 'https://www.cloudekhosting.com/tools.html'
}
