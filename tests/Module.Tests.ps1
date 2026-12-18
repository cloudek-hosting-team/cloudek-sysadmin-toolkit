# Builds the Gallery module into out/ and checks the two exported functions. Nothing outside out/ is changed.
BeforeAll {
    $repo = Join-Path $PSScriptRoot '..'
    & (Join-Path $repo 'build/Build-Module.ps1') | Out-Null
    Import-Module (Join-Path $repo 'out/CloudekSysadminToolkit/CloudekSysadminToolkit.psd1') -Force
}

AfterAll { Remove-Module CloudekSysadminToolkit -ErrorAction SilentlyContinue }

Describe 'CloudekSysadminToolkit module' {
    It 'exports only the two functions' {
        (Get-Command -Module CloudekSysadminToolkit).Name | Sort-Object | Should -Be @('Get-CloudekScript', 'Invoke-CloudekScript')
    }

    It 'lists every top-level script with an area and a synopsis, and no shared helpers' {
        $all = @(Get-CloudekScript)
        $all.Count | Should -BeGreaterThan 100
        $all.Path | Should -Not -Match '[\\/]common[\\/]'
        @($all | Where-Object { -not $_.Synopsis }).Name | Should -BeNullOrEmpty
    }

    It 'filters by area and by name' {
        @(Get-CloudekScript -Area dns-email).Area | Select-Object -Unique | Should -Be 'dns-email'
        (Get-CloudekScript -Name Test-HttpSecurityHeaders).Name | Should -Be 'Test-HttpSecurityHeaders'
    }

    It 'rejects a name that is not a plain script name' {
        { Invoke-CloudekScript -Name '../evil' } | Should -Throw
        { Invoke-CloudekScript -Name 'No-SuchScript' } | Should -Throw '*No toolkit script*'
    }

    It 'passes parameters through to the script' {
        $path = (Get-CloudekScript -Name Test-HttpSecurityHeaders).Path
        function global:Invoke-WebRequest { param($Uri) $null = $Uri; [pscustomobject]@{ Headers = @{ 'X-Frame-Options' = 'DENY' } } }
        try {
            $result = @(Invoke-CloudekScript -Name Test-HttpSecurityHeaders -Parameters @{ Url = 'https://example.test' })
            ($result | Where-Object Header -EQ 'X-Frame-Options').Status | Should -Be 'present'
            $path | Should -Exist
        } finally { Remove-Item function:global:Invoke-WebRequest }
    }
}
