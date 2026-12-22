BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Invoke-MsixAutoFixLoop on a real package
# -----------------------------------------------------------------------------
# The loop hung as soon as one stage was planned: it wrote the plan with its
# script blocks to plan.json. It also never saw that nothing new was planned.
# =============================================================================

Describe 'Invoke-MsixAutoFixLoop' -Tag 'Integration' {

    BeforeAll {
        if ($script:HaveMakeAppx) {
            $script:Work = Join-Path -Path $TestDrive -ChildPath 'loop'
            $null = New-Item -ItemType Directory -Path $script:Work -Force
            $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Work 'app.msix') -Files @(
                @{ Path = 'VFS\ProgramFilesX64\App\unins000.exe'; Bytes = [byte[]](0x4D, 0x5A) }
            )
            Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
            $script:App = $fx.PackagePath
        }
    }
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'applies the planned stages, writes a small plan.json and stops when nothing new is planned' {
        $out = Join-Path $script:Work 'fixed.msix'
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath $out -SkipSigning -Confirm:$false 6>$null
        try {
            $r.StopReason             | Should -Be 'NoNewFixes'
            $r.Passes.Count           | Should -Be 2
            $r.Passes[0].StageCount   | Should -BeGreaterThan 0
            $r.Passes[1].StopReason   | Should -Be 'NoNewFixes'

            $planFile = Join-Path $r.Passes[0].ArtifactPath 'plan.json'
            (Get-Item -LiteralPath $planFile).Length | Should -BeLessThan 10KB
            $plan = Get-Content -LiteralPath $planFile -Raw | ConvertFrom-Json
            $plan.Plan.Stage | Should -Contain 'RemoveUninstallers'
            @($plan.Plan)[0].PSObject.Properties.Name | Should -Be @('Stage', 'Reason')

            & (Get-Module MSIX) { param($p) _MsixGetPackagePayloadPath -PackagePath $p } $out | Should -Not -Contain 'VFS\ProgramFilesX64\App\unins000.exe'
        } finally {
            Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        }
    }

    It 'stops when a finding that stays plans the same stage again' {
        # A trace log that is read again every pass gives the same finding every pass.
        Mock -ModuleName MSIX Get-MsixCompatibilityReport {
            [pscustomobject]@{
                PackagePath     = $PackagePath
                Findings        = @([pscustomobject]@{ Severity = 'Info'; Category = 'ManifestFix:InstalledLocationVirtualization'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'z'; AppId = $null })
                SuggestedFixups = @()
            }
        }
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath (Join-Path $script:Work 'same.msix') -MaxPasses 4 -SkipSigning -Confirm:$false 6>$null
        Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        $r.StopReason   | Should -Be 'NoNewFixes'
        $r.Passes.Count | Should -Be 2
    }

    It 'a denied write in a trace: the manifest setting, and no PSF in the next pass' {
        # The next pass reads the same trace, from before the setting.
        $log = Join-Path $script:Work 'trace.log'
        Set-Content -LiteralPath $log -Encoding UTF8 -Value '[00:00:01.234 8472:A1B] CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED'
        Mock -ModuleName MSIX Add-MsixPsfV2 { }
        $out = Join-Path $script:Work 'traced.msix'
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath $out -TraceLogPath $log -SkipSigning -Confirm:$false 6>$null
        Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        Should -Invoke -ModuleName MSIX Add-MsixPsfV2 -Times 0 -Exactly
        $r.Passes.Count           | Should -Be 2
        $r.Passes[1].StageCount   | Should -Be 0
        (Get-MsixManifest -Path $out).OuterXml | Should -Match 'windows\.installedLocationVirtualization'
    }

    It '<Label> with -OutputPath shows the plan and changes nothing' -ForEach @(
        @{ Label = '-DryRun'; Preview = @{ DryRun = $true } }
        @{ Label = '-WhatIf'; Preview = @{ WhatIf = $true } }
    ) {
        $out = Join-Path $script:Work "preview$Label.msix"
        $before = (Get-FileHash -LiteralPath $script:App).Hash
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath $out @Preview 6>$null
        try {
            $r.Passes.Count           | Should -Be 1
            $r.Passes[0].StageCount   | Should -BeGreaterThan 0
            $r.SignedOk               | Should -BeFalse
            Join-Path $r.Passes[0].ArtifactPath 'plan.json' | Should -Exist
        } finally {
            Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        }
        $out | Should -Not -Exist
        (Get-FileHash -LiteralPath $script:App).Hash | Should -Be $before
    }
}
