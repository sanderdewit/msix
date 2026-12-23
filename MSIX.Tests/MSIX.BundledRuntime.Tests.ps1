BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable

    # An unpacked package as a plain folder: the scanner needs no more.
    function script:New-RuntimeWorkspace {
        param([string]$Executable = 'App\app.exe', [string[]]$Files, [hashtable]$Text = @{})
        $root = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        foreach ($file in @($Files) + @($Text.Keys)) {
            $path = Join-Path -Path $root -ChildPath $file
            $null = New-Item -ItemType Directory -Path (Split-Path -Path $path -Parent) -Force
            if ($Text.ContainsKey($file)) { [IO.File]::WriteAllText($path, $Text[$file]) }
            else { [IO.File]::WriteAllBytes($path, [byte[]](0x4D, 0x5A)) }
        }
        [IO.File]::WriteAllText((Join-Path $root 'AppxManifest.xml'), @"
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="Test.Runtime" Publisher="CN=Test" Version="1.0.0.0" />
  <Applications><Application Id="App" Executable="$Executable" EntryPoint="Windows.FullTrustApplication" /></Applications>
</Package>
"@)
        return $root
    }
    function script:Get-TestRuntime {
        param([string]$Workspace)
        Get-MsixBundledRuntime -PackagePath 'C:\nope.msix' -WorkspacePath $Workspace
    }

    $script:Java   = 'bin\java.exe', 'bin\javaw.exe', 'bin\server\jvm.dll', 'bin\server\classes.jsa', 'bin\vcruntime140.dll',
                     'lib\modules', 'lib\jrt-fs.jar', 'lib\security\cacerts', 'conf\security\java.security', 'legal\java.base\LICENSE'
    $script:DotNet = 'dotnet.exe', 'LICENSE.txt', 'ThirdPartyNotices.txt', 'host\fxr\8.0.1\hostfxr.dll',
                     'shared\Microsoft.NETCore.App\8.0.1\coreclr.dll', 'shared\Microsoft.WindowsDesktop.App\8.0.1\PresentationCore.dll'
    $script:Python = 'python.exe', 'pythonw.exe', 'python3.dll', 'python312.dll', 'python312.zip', 'vcruntime140.dll', '_ssl.pyd', 'libssl-3.dll',
                     'Lib\os.py', 'Lib\site-packages\pip\__init__.py', 'Lib\site-packages\pip-24.0.dist-info\METADATA', 'Scripts\pip3.12.exe'
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Get-MsixBundledRuntime: only a folder with nothing but the runtime may go
# -----------------------------------------------------------------------------
# Deduplication deletes the runtime's whole folder. For a self-contained .NET
# app that folder is the app itself, and its own DLLs went with it.
# =============================================================================

Describe 'Get-MsixBundledRuntime' -Tag 'Heuristics' {

    It 'a separate <Kind> runtime can be removed automatically' -ForEach @(
        @{ Kind = 'Java' }, @{ Kind = 'DotNet' }
    ) {
        $files = @((Get-Variable -Name $Kind -Scope Script -ValueOnly) | ForEach-Object { "App\rt\$_" })
        $rt = @(Get-TestRuntime (New-RuntimeWorkspace -Files (@('App\app.exe', 'App\business.dll') + $files)))
        $rt.Count          | Should -Be 1
        $rt[0].Kind        | Should -Be $Kind
        $rt[0].RuntimeRoot | Should -Be 'App\rt'
        $rt[0].OtherFiles  | Should -BeNullOrEmpty
        $rt[0].Blocker     | Should -BeNullOrEmpty
        $rt[0].CanAutoFix  | Should -BeTrue
    }

    It 'a separate Python runtime stays: nothing would point the app to another copy' {
        $rt = @(Get-TestRuntime (New-RuntimeWorkspace -Files (@('App\app.exe') + @($script:Python | ForEach-Object { "App\rt\$_" }))))
        $rt.Count         | Should -Be 1
        $rt[0].Kind       | Should -Be 'Python'
        $rt[0].OtherFiles | Should -BeNullOrEmpty
        $rt[0].CanAutoFix | Should -BeFalse
        $rt[0].Blocker    | Should -Match 'by its path'
    }

    It '<Kind> with <Extra> in its folder stays' -ForEach @(
        @{ Kind = 'Java';   Extra = 'app.exe' }
        @{ Kind = 'Java';   Extra = 'bin\app.bat' }
        @{ Kind = 'Java';   Extra = 'lib\app.jar' }
        @{ Kind = 'DotNet'; Extra = 'business.dll' }
        @{ Kind = 'DotNet'; Extra = 'shared\Contoso.App\1.0.0\contoso.dll' }
        @{ Kind = 'Python'; Extra = 'main.py' }
        @{ Kind = 'Python'; Extra = 'Lib\site-packages\requests\api.py' }
    ) {
        $files = @((Get-Variable -Name $Kind -Scope Script -ValueOnly) + $Extra | ForEach-Object { "App\rt\$_" })
        $rt = @(Get-TestRuntime (New-RuntimeWorkspace -Files (@('App\app.exe') + $files)))
        $rt.Count         | Should -Be 1
        $rt[0].CanAutoFix | Should -BeFalse
        $rt[0].OtherFiles | Should -Be @("App\rt\$Extra")
        $rt[0].Blocker    | Should -BeLike "*not part of the runtime*$Extra*"
    }

    It 'a self-contained .NET app is not a removable runtime' {
        $rt = @(Get-TestRuntime (New-RuntimeWorkspace -Files 'App\app.exe', 'App\hostfxr.dll', 'App\coreclr.dll', 'App\business.dll'))
        $rt.Count          | Should -Be 1
        $rt[0].RuntimeRoot | Should -Be 'App'
        $rt[0].CanAutoFix  | Should -BeFalse
        $rt[0].Blocker     | Should -Match 'self-contained'
    }

    It 'a runtime that the app itself is started with stays' {
        $files = @($script:Java | ForEach-Object { "App\jre\$_" })
        $rt = @(Get-TestRuntime (New-RuntimeWorkspace -Executable 'App\jre\bin\javaw.exe' -Files $files))
        $rt[0].CanAutoFix | Should -BeFalse
        $rt[0].Blocker    | Should -BeLike '*App\jre\bin\javaw.exe*'
    }

    It 'a runtime in the package root stays, and does not break the scan' {
        $rt = @(Get-TestRuntime (New-RuntimeWorkspace -Executable 'app.exe' -Files (@('app.exe') + $script:Java)))
        $rt.Count          | Should -Be 1
        $rt[0].RuntimeRoot | Should -Be '.'
        $rt[0].CanAutoFix  | Should -BeFalse
    }

    It 'own modules in a jlink image and own paths in a Python ._pth file count as the app''s' {
        $java = @(Get-TestRuntime (New-RuntimeWorkspace -Files (@($script:Java | ForEach-Object { "App\rt\$_" })) -Text @{
            'App\rt\release' = "JAVA_VERSION=`"21`"`nMODULES=`"java.base java.desktop jdk.unsupported com.contoso.app`"`n" }))
        $java[0].OtherFiles | Should -Be @('App\rt\release')
        $plain = @(Get-TestRuntime (New-RuntimeWorkspace -Files (@($script:Java | ForEach-Object { "App\rt\$_" })) -Text @{
            'App\rt\release' = "JAVA_VERSION=`"21`"`nMODULES=`"java.base java.desktop jdk.unsupported`"`n" }))
        $plain[0].CanAutoFix | Should -BeTrue

        $python = @(Get-TestRuntime (New-RuntimeWorkspace -Files (@($script:Python | ForEach-Object { "App\rt\$_" })) -Text @{
            'App\rt\python312._pth' = "python312.zip`r`n.`r`n..\app`r`nimport site`r`n" }))
        $python[0].OtherFiles | Should -Be @('App\rt\python312._pth')
    }
}

Describe 'DeduplicateBundledRuntime keeps the files of a self-contained app' -Tag 'Integration' {

    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'leaves the package as it is and says why' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'selfcontained.msix') -Executable 'App\a.exe' -Files @(
            foreach ($name in 'hostfxr.dll', 'coreclr.dll', 'business.dll') { @{ Path = "App\$name"; Bytes = [byte[]](0x4D, 0x5A) } })
        $report = Get-MsixCompatibilityReport -PackagePath $fx.PackagePath 6>$null
        ($report.Findings | Where-Object Category -eq 'BundledRuntime').Recommendation | Should -Match 'no autofix: this is a self-contained'

        $out = Join-Path $TestDrive 'selfcontained-fixed.msix'
        $log = Invoke-MsixAutoFixFromAnalysis -Report $report -PackagePath $fx.PackagePath -OutputPath $out -SkipSigning -Confirm:$false `
            -DeduplicateBundledRuntime -RuntimeFrameworkName 'Contoso.NET' -RuntimeFrameworkMinVersion 8.0.1.0 -RuntimeFrameworkPublisher 'CN=Contoso' 6>&1 | Out-String -Width 4096
        $log | Should -Match "leaving the DotNet runtime in 'App' as it is"
        $log | Should -Not -Match 'Stripped bundled runtime'
        if (-not (Test-Path -LiteralPath $out)) { $out = $fx.PackagePath }
        & (Get-Module MSIX) { param($p) _MsixGetPackagePayloadPath -PackagePath $p } $out | Should -Contain 'App\business.dll'
    }
}
