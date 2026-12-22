BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Get-MsixCompatibilityReport: every suggested fix, once
# -----------------------------------------------------------------------------
# 'Select-Object -Unique' takes any two hashtables, and any two objects of one
# type, for the same thing: of several suggestions only the first was left.
# =============================================================================

Describe 'Get-MsixCompatibilityReport suggestions' -Tag 'Integration' {

    BeforeAll {
        if ($script:HaveMakeAppx) {
            $script:Work = Join-Path -Path $TestDrive -ChildPath 'report'
            $null = New-Item -ItemType Directory -Path $script:Work -Force
            $script:App = (New-MsixTestFixture -OutputPath (Join-Path $script:Work 'app.msix')).PackagePath
            $script:Log = Join-Path $script:Work 'trace.log'
            Set-Content -LiteralPath $script:Log -Encoding UTF8 -Value @(
                '[00:00:01.234 8472:A1B] CreateFileW: C:\Program Files\WindowsApps\App\log.txt -> ACCESS_DENIED'
                '[00:00:01.300 8472:A1B] CreateFileW: C:\Program Files\WindowsApps\App\other.txt -> ACCESS_DENIED'
                '[00:00:01.400 8472:A1B] RegCreateKeyExW: HKLM\SOFTWARE\App -> ACCESS_DENIED'
            )
        }
    }
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'suggests a manifest fix for the files and one for the registry, each once' {
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -TraceLogPath $script:Log 6>$null
        @($r.Findings | Where-Object Category -eq 'FileRedirectionFixup').Count | Should -Be 2 -Because 'the trace holds two denied files'
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixFileSystemWriteVirtualization', 'Set-MsixRegistryWriteVirtualization')
        @($r.SuggestedFixups).dll           | Should -Be @('RegLegacyFixups.dll')
    }

    It 'does not suggest what the manifest already declares' {
        $done = Join-Path $script:Work 'virtualization.msix'
        Set-MsixFileSystemWriteVirtualization -PackagePath $script:App -OutputPath $done -SkipSigning -Confirm:$false 6>$null
        $r = Get-MsixCompatibilityReport -PackagePath $done -TraceLogPath $script:Log 6>$null
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixRegistryWriteVirtualization')
    }

    It 'keeps fixups with other settings apart and drops an exact repeat' {
        Mock -ModuleName MSIX Get-MsixStaticAnalysis {
            foreach ($base in 'one/', 'two/', 'one/') {
                [pscustomobject]@{ Severity = 'Error'; Category = 'FileRedirectionFixup'; Symptom = 'x'; Evidence = 'x'; AppId = $null
                                   Recommendation = "Apply FileRedirectionFixup -Base '$base'" }
            }
        }
        $r = Get-MsixCompatibilityReport -PackagePath $script:App 6>$null
        @($r.SuggestedFixups).Count | Should -Be 2
        @($r.SuggestedFixups | ForEach-Object { $_.config.redirectedPaths.packageRelative[0].base }) | Should -Be @('one/', 'two/')
    }

    It 'an uninstaller left in the package does not loosen the file isolation' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Work 'unins.msix') -Files @(
            @{ Path = 'VFS\ProgramFilesX64\App\unins000.exe'; Bytes = [byte[]](0x4D, 0x5A) }
        )
        $r = Get-MsixCompatibilityReport -PackagePath $fx.PackagePath 6>$null
        $r.Findings.Category | Should -Contain 'UninstallerArtifact'
        $r.Findings.Category | Should -Not -Contain 'ManifestFix:FileSystemWriteVirtualization'

        $fixed = Join-Path $script:Work 'unins-fixed.msix'
        $null = Invoke-MsixAutoFixFromAnalysis -Report $r -PackagePath $fx.PackagePath -OutputPath $fixed -SkipSigning -Confirm:$false 6>$null
        (Get-MsixManifest -Path $fixed).OuterXml | Should -Not -Match 'FileSystemWriteVirtualization'
    }
}

Describe 'PSF options without fixups' -Tag 'AutoFix' {

    BeforeEach {
        if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.'; return }
        $script:Plain = (New-MsixTestFixture -OutputPath (Join-Path $TestDrive "plain-$([guid]::NewGuid().ToString('N')).msix")).PackagePath
        # The mock keeps Add-MsixPsfV2's parameters, so $null for -Fixups still fails.
        Mock -ModuleName MSIX Add-MsixPsfV2 { }
        Mock -ModuleName MSIX Invoke-MsixSigning { }
    }

    It 'Invoke-MsixAutoFix takes -PsfAppOptions alone' {
        Invoke-MsixAutoFix -PackagePath $script:Plain -PsfAppOptions @(@{ id = 'App'; arguments = '/x' }) -Confirm:$false 6>$null
        Should -Invoke -ModuleName MSIX Add-MsixPsfV2 -Times 1 -Exactly -ParameterFilter { @($Fixups).Count -eq 0 -and $AppOptions[0].arguments -eq '/x' }
    }

    It 'Invoke-MsixPipeline takes a PSF block without Fixups' {
        $null = Invoke-MsixPipeline -PackagePath $script:Plain -Confirm:$false 6>$null -Config @{
            PSF     = @{ AppOptions = @(@{ id = 'App'; arguments = '/x' }) }
            Signing = @{ Skip = $true }
        }
        Should -Invoke -ModuleName MSIX Add-MsixPsfV2 -Times 1 -Exactly -ParameterFilter { @($Fixups).Count -eq 0 }
    }
}
