BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
}

AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Limitations knowledge base' -Tag 'Limitations' {

    It 'Has at least 10 entries' {
        (Get-MsixLimitation).Count | Should -BeGreaterOrEqual 10
    }

    It 'Filters by severity' {
        $blockers = Get-MsixLimitation -Severity blocker
        $blockers | ForEach-Object { $_.Severity | Should -Be 'blocker' }
    }

    It 'Filters by id' {
        $r = @(Get-MsixLimitation -Id 'no-drivers')
        $r.Count | Should -Be 1
        $r[0].Severity | Should -Be 'blocker'
    }

    It '-ExcludeVendor drops non-msft-docs' {
        $r = Get-MsixLimitation -ExcludeVendor
        $r | ForEach-Object { $_.Source | Should -Be 'msft-docs' }
    }

    It 'names what works for writes in the package folder and under HKLM' {
        (Get-MsixLimitation -Id 'install-dir-readonly').Workaround | Should -Match 'Set-MsixInstalledLocationVirtualization.*PSF FileRedirectionFixup'
        $hklm = Get-MsixLimitation -Id 'hklm-redirected'
        $hklm.Workaround | Should -Match 'No manifest setting.*RegLegacyFixups'
        "$($hklm.Title) $($hklm.Description)" | Should -Not -Match 'redirected|diverted'
    }

    It 'Every entry has the required fields' {
        foreach ($e in Get-MsixLimitation) {
            $e.Id          | Should -Not -BeNullOrEmpty
            $e.Title       | Should -Not -BeNullOrEmpty
            $e.Severity    | Should -BeIn @('blocker','medium','low')
            $e.Source      | Should -BeIn @('msft-docs','mixed','vendor')
            $e.Description | Should -Not -BeNullOrEmpty
            $e.Workaround  | Should -Not -BeNullOrEmpty
        }
    }
}
