BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# .msixbundle handling (#125) + resources.pri regeneration (#124)
# =============================================================================

Describe 'msixbundle handling (issue #125)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-bndl-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue } }

    It 'New-MsixBundle + Get-MsixBundleInfo round-trips the identity' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'app.msix')
        $bundle = Join-Path $script:Dir 'app.msixbundle'
        $r = New-MsixBundle -PackagePaths $fx.PackagePath -OutputPath $bundle -SkipSigning
        $r.PackageCount | Should -Be 1
        Test-Path -LiteralPath $bundle | Should -BeTrue

        $info = @(Get-MsixBundleInfo -BundlePath $bundle)
        $info.Count | Should -Be 1
        $info[0].Architecture | Should -Be 'x64'
        $info[0].Version      | Should -Match '^\d+\.\d+\.\d+\.\d+$'
    }

    It 'Expand-MsixBundle extracts the inner packages' {
        $bundle = Join-Path $script:Dir 'app.msixbundle'
        Test-Path -LiteralPath $bundle | Should -BeTrue
        $x = Expand-MsixBundle -BundlePath $bundle -Destination (Join-Path $script:Dir 'exp')
        @($x.Packages).Count | Should -BeGreaterThan 0
        $x.Packages[0] | Should -Match '\.(msix|appx)$'
    }

    It 'Invoke-MsixBundleOperation mutates every inner package and rebundles' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'op-base.msix')
        $bundle = Join-Path $script:Dir 'op.msixbundle'
        New-MsixBundle -PackagePaths $fx.PackagePath -OutputPath $bundle -SkipSigning | Out-Null

        $r = Invoke-MsixBundleOperation -BundlePath $bundle -Operation {
            param($pkg)
            Add-MsixCapability -PackagePath $pkg -Names internetClient -SkipSigning
        } -SkipSigning
        $r.PackagesProcessed | Should -Be 1

        $x = Expand-MsixBundle -BundlePath $bundle -Destination (Join-Path $script:Dir 'op-verify')
        [xml]$m = Get-MsixManifest -Path $x.Packages[0]
        $cap = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'internetClient' }
        $cap | Should -Not -BeNullOrEmpty
    }

    It 'Invoke-MsixBundleOperation -Architecture passes through non-matching packages' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'arch-base.msix')
        $bundle = Join-Path $script:Dir 'arch.msixbundle'
        New-MsixBundle -PackagePaths $fx.PackagePath -OutputPath $bundle -SkipSigning | Out-Null

        # Fixture is x64; restricting to arm64 must process nothing.
        $r = Invoke-MsixBundleOperation -BundlePath $bundle -Architecture arm64 -Operation {
            param($pkg) Add-MsixCapability -PackagePath $pkg -Names internetClient -SkipSigning
        } -SkipSigning
        $r.PackagesProcessed     | Should -Be 0
        $r.PackagesPassedThrough | Should -Be 1
    }

    It 'Invoke-MsixBundleOperation <What>' -ForEach @(
        @{ What = 'keeps the version of the bundle';           Old = '5.6.7.0';     Bump = $false; Expected = '5.6.7.0' }
        @{ What = 'follows a higher version of the packages';  Old = '1.0.0.0';     Bump = $true;  Expected = '1.0.1.0' }
        @{ What = 'keeps a version above that of the packages'; Old = '2026.1.2.3'; Bump = $true;  Expected = '2026.1.2.3' }
        @{ What = 'takes -BundleVersion';                      Old = '5.6.7.0';     Bump = $false; Expected = '5.6.8.0'; With = @{ BundleVersion = '5.6.8.0' } }
    ) {
        if (-not $With) { $With = @{} }
        $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'ver-base.msix')
        $bundle = Join-Path $script:Dir 'ver.msixbundle'
        $null = New-MsixBundle -PackagePaths $fx.PackagePath -OutputPath $bundle -BundleVersion $Old -SkipSigning 6>$null
        $operation = if ($Bump) { { param($pkg) Update-MsixPackageVersion -PackagePath $pkg -Component Build -SkipSigning } }
                     else       { { param($pkg) Add-MsixCapability -PackagePath $pkg -Names internetClient -SkipSigning } }
        $log = Invoke-MsixBundleOperation -BundlePath $bundle -Operation $operation -SkipSigning @With 6>&1 | Out-String -Width 4096
        $log | Should -Not -Match '\[Warning\]'

        $folder = Join-Path $script:Dir ([guid]::NewGuid().ToString('N'))
        $null = Expand-MsixBundle -BundlePath $bundle -Destination $folder 6>$null
        [xml]$m = Get-Content -LiteralPath (Join-Path $folder 'AppxMetadata\AppxBundleManifest.xml') -Raw
        $m.Bundle.Identity.Version | Should -Be $Expected
    }

    It 'writes to -OutputPath without touching the original bundle' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'out-base.msix')
        $bundle = Join-Path $script:Dir 'out.msixbundle'
        $out    = Join-Path $script:Dir 'out-modified.msixbundle'
        New-MsixBundle -PackagePaths $fx.PackagePath -OutputPath $bundle -SkipSigning | Out-Null
        $before = (Get-Item -LiteralPath $bundle).Length

        Invoke-MsixBundleOperation -BundlePath $bundle -OutputPath $out -Operation {
            param($pkg) Add-MsixCapability -PackagePath $pkg -Names internetClient -SkipSigning
        } -SkipSigning | Out-Null

        Test-Path -LiteralPath $out | Should -BeTrue
        (Get-Item -LiteralPath $bundle).Length | Should -Be $before -Because 'the original bundle must be left untouched'
    }
}

Describe 'resources.pri regeneration (issue #124)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        $script:MakePriAvailable = $false
        if ($script:ToolingAvailable) {
            $tr = & (Get-Module MSIX) { Get-MsixToolsRoot }
            # Both root layouts: <root>\Tools\MakePri.exe (vendored) and <root>\makepri.exe
        # (a system Windows SDK bin\<ver>\<arch> root). See _MsixToolPath (#151).
        $script:MakePriAvailable = [bool](@('Tools\MakePri.exe', 'MakePri.exe') |
            Where-Object { Test-Path -LiteralPath (Join-Path -Path $tr -ChildPath $_) } |
            Select-Object -First 1)
        }
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-pri-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach {
        if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' }
        elseif (-not $script:MakePriAvailable) { Set-ItResult -Skipped -Because 'MakePri.exe not available.' }
    }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue } }

    It 'Update-MsixResourcePri regenerates resources.pri and repacks a valid package' {
        $fx  = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'pri-base.msix')
        $out = Join-Path $script:Dir 'pri.msix'
        { Update-MsixResourcePri -PackagePath $fx.PackagePath -OutputPath $out -SkipSigning } | Should -Not -Throw
        Test-Path -LiteralPath $out | Should -BeTrue
        # Package still valid + openable.
        { $null = [xml](Get-MsixManifest -Path $out) } | Should -Not -Throw
    }

    It 'Set-MsixBrandMetadata -RegeneratePri replaces the ms-resource literal and rebuilds pri' {
        $fx  = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'brand-base.msix')
        $pri = Join-Path $script:Dir 'brand-pri.msix'
        # Seed an ms-resource DisplayName.
        Set-MsixBrandMetadata -PackagePath $fx.PackagePath -DisplayName 'ms-resource:AppName' `
            -OutputPath $pri -SkipSigning
        $out = Join-Path $script:Dir 'brand-out.msix'
        { Set-MsixBrandMetadata -PackagePath $pri -DisplayName 'Literal Brand' `
            -RegeneratePri -OutputPath $out -SkipSigning } | Should -Not -Throw
        [xml]$m = Get-MsixManifest -Path $out
        $m.Package.Properties.DisplayName | Should -Be 'Literal Brand'
    }
}
