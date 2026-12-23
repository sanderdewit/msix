# Compare-MsixPackage: what counts as a change between two packages.

BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable

    function New-ComparePackage {
        [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
        param([string]$Name, [hashtable]$Files, [string]$Version = '1.0.0.0')
        $spec = foreach ($path in $Files.Keys) { @{ Path = $path; Bytes = [Text.Encoding]::ASCII.GetBytes($Files[$path]) } }
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive "$Name.msix") -Version $Version -Files $spec
        Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
        $fx.PackagePath
    }
    if ($script:HaveMakeAppx) {
        $script:Base    = New-ComparePackage -Name 'base'    -Files @{ 'App\a.txt' = 'one'; 'App\b.txt' = 'two' }
        $script:Same    = New-ComparePackage -Name 'same'    -Files @{ 'App\a.txt' = 'one'; 'App\b.txt' = 'two' }
        $script:OneFile = New-ComparePackage -Name 'onefile' -Files @{ 'App\a.txt' = 'uno'; 'App\b.txt' = 'two' }
        $script:Newer   = New-ComparePackage -Name 'newer'   -Files @{ 'App\a.txt' = 'one'; 'App\b.txt' = 'three'; 'App\c.txt' = 'x' } -Version '1.0.0.1'
    }
}

AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Compare-MsixPackage' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'finds no change between two builds of the same files' {
        $diff = Compare-MsixPackage -LeftPath $script:Base -RightPath $script:Same
        $diff.HasChanges | Should -BeFalse
        $diff.FileChanges.Count | Should -Be 0
    }

    It 'finds one changed file, without the block map that changes with it' {
        # The block map was listed too. And in Windows PowerShell a single
        # change had no Count, so HasChanges stayed false for it.
        $diff = Compare-MsixPackage -LeftPath $script:Base -RightPath $script:OneFile
        $diff.HasChanges               | Should -BeTrue
        $diff.FileChanges.Count        | Should -Be 1
        $diff.FileChanges[0].Path      | Should -Be 'App\a.txt'
        $diff.FileChanges[0].Status    | Should -Be 'Modified-Content'
        $diff.ManifestChanges.Count    | Should -Be 0
    }

    It 'lists files that are new, gone or of another size, and the version' {
        $diff = Compare-MsixPackage -LeftPath $script:Base -RightPath $script:Newer
        @($diff.FileChanges | ForEach-Object { "$($_.Path) $($_.Status)" } | Sort-Object) | Should -Be 'App\b.txt Modified-Size', 'App\c.txt Added', 'AppxManifest.xml Modified-Content'
        $diff.ManifestChanges[0].Field | Should -Be 'Identity.Version'
        (Compare-MsixPackage -LeftPath $script:Newer -RightPath $script:Base).FileChanges.Status | Should -Contain 'Removed'
    }

    It 'leaves out <Pattern>' -ForEach @(
        @{ Pattern = '\\App\\';                 Expected = 'AppxBlockMap.xml', 'AppxManifest.xml' }
        @{ Pattern = '^App\\', '\\AppxBlockMap'; Expected = 'AppxManifest.xml' }
        @{ Pattern = '\.xml$', '\\c\.txt$';      Expected = 'App\b.txt' }
        @{ Pattern = @();                        Expected = 'App\b.txt', 'App\c.txt', 'AppxBlockMap.xml', 'AppxManifest.xml' }
    ) {
        $diff = Compare-MsixPackage -LeftPath $script:Base -RightPath $script:Newer -ExcludePathPattern $Pattern
        @($diff.FileChanges | ForEach-Object { $_.Path } | Sort-Object) | Should -Be $Expected
    }
}
