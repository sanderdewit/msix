BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    Add-Type -AssemblyName System.IO.Compression.FileSystem

    # Writes a minimal AppxManifest.xml with the given Identity Name + a marker
    # so we can tell which manifest a reader returned.
    function script:New-TestManifestXml {
        param([string]$Name, [string]$Executable, [string]$Marker)
        @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="$Name" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64"/>
  <Properties><DisplayName>$Marker</DisplayName><PublisherDisplayName>t</PublisherDisplayName><Logo>l.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0"/></Dependencies>
  <Resources><Resource Language="en-us"/></Resources>
  <Applications>
    <Application Id="App" Executable="$Executable" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="$Marker" Description="d" BackgroundColor="transparent" Square150x150Logo="l.png" Square44x44Logo="l.png"/>
    </Application>
  </Applications>
</Package>
"@
    }
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Nested / sparse package regression tests (0.73.1)
# -----------------------------------------------------------------------------
# Three latent bugs fixed here, all reproduced by Notepad++-8.9.4.msix:
#   1. MakeAppx VALIDATES the inner manifest on unpack; a sparse inner package
#      legitimately references an external exe, so unpack crashed (0x80080204).
#   2. An 8.3 short-path segment in the inner temp dir corrupted the payload
#      copy's relative paths, mis-filing the inner AppxManifest.xml under a
#      'NN\AppxManifest.xml' path inside the outer VFS.
#   3. Get-MsixManifest matched AppxManifest.xml by BASENAME (-First 1), so on a
#      package carrying a nested manifest it could return the wrong one.
# =============================================================================

Describe 'Get-MsixManifest picks the package-root manifest (bug 3)' -Tag 'NestedPackage' {

    It 'returns the ROOT AppxManifest.xml even when a nested one exists under VFS' {
        $pkg = Join-Path -Path $TestDrive -ChildPath 'twomanifests.msix'
        $zip = [IO.Compression.ZipFile]::Open($pkg, 'Create')
        try {
            # Nested manifest FIRST in the archive (so a naive -First 1 grabs it).
            $nested = $zip.CreateEntry('VFS/ProgramFilesX64/App/sub/AppxManifest.xml')
            $w = [IO.StreamWriter]::new($nested.Open())
            try { $w.Write((New-TestManifestXml -Name 'Inner.Sub' -Executable 'x.exe' -Marker 'INNER')) } finally { $w.Dispose() }
            # Real root manifest second.
            $root = $zip.CreateEntry('AppxManifest.xml')
            $w2 = [IO.StreamWriter]::new($root.Open())
            try { $w2.Write((New-TestManifestXml -Name 'Outer.Real' -Executable 'app.exe' -Marker 'ROOT')) } finally { $w2.Dispose() }
        } finally { $zip.Dispose() }

        $m = Get-MsixManifest -Path $pkg
        $m.Package.Identity.Name        | Should -Be 'Outer.Real'
        $m.Package.Properties.DisplayName | Should -Be 'ROOT'
    }
}

Describe 'Import-MsixSparseShellExtension handles a real sparse nested package (bugs 1 & 2)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-nest-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue } }

    It 'unpacks a validation-rejecting inner package and produces exactly one manifest, no corruption' {
        # Outer fixture with a nested folder for the sparse package.
        $outer = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'outer.msix') -Files @(
            @{ Path = 'VFS\ProgramFilesX64\App\contextMenu\ShellExt.dll'; Bytes = [byte[]](0x4D, 0x5A, 1, 2, 3) }
        )

        # Build a SPARSE inner .msix by ZIP (MakeAppx pack would itself reject
        # the external-exe reference). Its Application Executable points at a
        # file that lives in the OUTER package, exactly like NppShell.
        $innerMsix = Join-Path $script:Dir 'Nested.msix'
        $z = [IO.Compression.ZipFile]::Open($innerMsix, 'Create')
        try {
            $me = $z.CreateEntry('AppxManifest.xml')
            $w = [IO.StreamWriter]::new($me.Open())
            try { $w.Write((New-TestManifestXml -Name 'Nested.Sparse' -Executable 'notepad++.exe' -Marker 'NESTED')) } finally { $w.Dispose() }
            $de = $z.CreateEntry('ExtraPayload.dll')
            $w2 = [IO.StreamWriter]::new($de.Open())
            try { $w2.Write('MZ-stub') } finally { $w2.Dispose() }
        } finally { $z.Dispose() }

        # Place the inner .msix inside the outer package payload.
        $withNested = Join-Path $script:Dir 'outer-nested.msix'
        & (Get-Module MSIX) { param($p, $d) Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe') -ArgumentList @('unpack', '/p', $p, '/d', $d, '/o') | Out-Null } $outer.PackagePath (Join-Path $script:Dir 'stage')
        $ctxDir = Join-Path $script:Dir 'stage\VFS\ProgramFilesX64\App\contextMenu'
        Copy-Item -LiteralPath $innerMsix -Destination (Join-Path $ctxDir 'Nested.msix') -Force
        & (Get-Module MSIX) { param($s, $o) Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe') -ArgumentList @('pack', '/p', $o, '/d', $s, '/o') } (Join-Path $script:Dir 'stage') $withNested | Out-Null

        $out = Join-Path $script:Dir 'merged.msix'
        # Bug 1: this used to throw on the inner unpack (MakeAppx validation).
        { Import-MsixSparseShellExtension -PackagePath $withNested `
              -NestedPackagePath 'VFS\ProgramFilesX64\App\contextMenu\Nested.msix' `
              -OutputPath $out -SkipSigning } | Should -Not -Throw

        # Bug 2: exactly one AppxManifest.xml (no stray nested copy under VFS).
        $zip = [IO.Compression.ZipFile]::OpenRead($out)
        try {
            $manifests = @($zip.Entries | Where-Object { $_.Name -eq 'AppxManifest.xml' })
            $manifests.Count | Should -Be 1
            $manifests[0].FullName | Should -Be 'AppxManifest.xml'
            # inner payload was lifted into the outer VFS
            @($zip.Entries | Where-Object { $_.Name -eq 'ExtraPayload.dll' }).Count | Should -BeGreaterThan 0
            # the redundant nested .msix is gone
            @($zip.Entries | Where-Object { $_.Name -eq 'Nested.msix' }).Count | Should -Be 0
        } finally { $zip.Dispose() }

        # Bug 3: the reader returns the real root identity.
        $m = Get-MsixManifest -Path $out
        $m.Package.Identity.Name | Should -Not -Be 'Nested.Sparse'
    }
}

Describe 'AutoFix merges every nested shell-extension package, and only those' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        # A package as a plain zip: names percent-encoded, as MakeAppx writes them.
        function script:New-NestedPackageContent {
            param([string]$Name, [string]$Clsid, [string]$Dll, [string]$Program = 'app.exe', [switch]$Framework)
            # Declared inside the Application, like NppShell.msix of Notepad++ and code_x64.appx of VS Code.
            $body = if ($Framework) { '' } else {
                "<Applications><Application Id=`"Inner`" Executable=`"$Program`"><Extensions>" +
                "<desktop4:Extension Category=`"windows.fileExplorerContextMenus`"><desktop4:FileExplorerContextMenus><desktop5:ItemType Type=`"*`">" +
                "<desktop5:Verb Id=`"Open`" Clsid=`"$Clsid`"/></desktop5:ItemType></desktop4:FileExplorerContextMenus></desktop4:Extension>" +
                "<com:Extension Category=`"windows.comServer`"><com:ComServer><com:SurrogateServer DisplayName=`"$Name`">" +
                "<com:Class Id=`"$Clsid`" Path=`"$Dll`" ThreadingModel=`"STA`"/></com:SurrogateServer></com:ComServer></com:Extension>" +
                "<uap3:Extension Category=`"windows.appExecutionAlias`"/></Extensions></Application></Applications>"
            }
            $manifest = '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10" ' +
                'xmlns:uap3="http://schemas.microsoft.com/appx/manifest/uap/windows10/3" xmlns:desktop4="http://schemas.microsoft.com/appx/manifest/desktop/windows10/4" xmlns:desktop5="http://schemas.microsoft.com/appx/manifest/desktop/windows10/5">' +
                "<Identity Name=`"$Name`" Publisher=`"CN=Test`" Version=`"1.0.0.0`"/><Properties><Framework>$("$([bool]$Framework)".ToLower())</Framework></Properties>$body</Package>"
            $stream = New-Object -TypeName IO.MemoryStream
            $zip = New-Object -TypeName IO.Compression.ZipArchive -ArgumentList $stream, ([IO.Compression.ZipArchiveMode]::Create), $true
            foreach ($file in @{ Name = 'AppxManifest.xml'; Text = $manifest }, @{ Name = [Uri]::EscapeUriString($Dll.Replace('\', '/')); Text = "payload of $Name" }) {
                $writer = New-Object -TypeName IO.StreamWriter -ArgumentList $zip.CreateEntry($file.Name).Open()
                $writer.Write($file.Text); $writer.Dispose()
            }
            $zip.Dispose()
            return , $stream.ToArray()
        }
        function script:Get-PayloadPath { param([string]$Path) & (Get-Module MSIX) { param($p) _MsixGetPackagePayloadPath -PackagePath $p } $Path }
        # "<application id> <category> <class id> <dll>" of every shell declaration in a package
        function script:Get-ShellDeclaration {
            param([string]$Path)
            [xml]$m = Get-MsixManifest -Path $Path
            foreach ($node in $m.SelectNodes("//*[local-name()='Class' or local-name()='Verb']")) {
                $ext = $node.SelectSingleNode("ancestor::*[local-name()='Extension']")
                "$($ext.ParentNode.ParentNode.GetAttribute('Id')) $($ext.GetAttribute('Category')) $($node.GetAttribute('Id') + $node.GetAttribute('Clsid') -replace '^Open') $($node.GetAttribute('Path'))".TrimEnd()
            }
        }
        $script:TwoApps = @'
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10" xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities" IgnorableNamespaces="uap rescap">
  <Identity Name="Test.TwoApps" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>T</DisplayName><PublisherDisplayName>T</PublisherDisplayName><Logo>Assets\logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0" /></Dependencies>
  <Resources><Resource Language="en-us" /></Resources>
  <Applications>
    <Application Id="First" Executable="App\first.exe" EntryPoint="Windows.FullTrustApplication"><uap:VisualElements DisplayName="T" Description="T" BackgroundColor="transparent" Square150x150Logo="Assets\logo.png" Square44x44Logo="Assets\logo.png" /></Application>
    <Application Id="Second" Executable="App\second.exe" EntryPoint="Windows.FullTrustApplication"><uap:VisualElements DisplayName="T" Description="T" BackgroundColor="transparent" Square150x150Logo="Assets\logo.png" Square44x44Logo="Assets\logo.png" /></Application>
  </Applications>
  <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
</Package>
'@
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'merges two of them, with spaces in the file names, and leaves a framework package alone' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'three.msix') -ManifestXml $script:TwoApps -Executable 'App\first.exe' -Files @(
            @{ Path = 'App\second.exe';         Bytes = [byte[]](0x4D, 0x5A) }
            @{ Path = 'App\menu\One.msix';     Bytes = New-NestedPackageContent -Name 'Nested.One' -Clsid 'aaaaaaaa-0000-0000-0000-000000000001' -Dll 'Ext\My File.dll' -Program 'second.exe' }
            @{ Path = 'App\menu\Two.msix';     Bytes = New-NestedPackageContent -Name 'Nested.Two' -Clsid 'aaaaaaaa-0000-0000-0000-000000000002' -Dll 'Two.dll' }
            @{ Path = 'App\redist\VCLibs.appx'; Bytes = New-NestedPackageContent -Name 'Some.Framework' -Dll 'crt.dll' -Framework }
        )
        $found = @(Get-MsixNestedPackageCandidate -PackagePath $fx.PackagePath | Sort-Object Path)
        $found.Path     | Should -Be @('App\menu\One.msix', 'App\menu\Two.msix', 'App\redist\VCLibs.appx')
        $found.CanMerge | Should -Be @($true, $true, $false)

        $out = Join-Path $TestDrive 'three-fixed.msix'
        $report = [pscustomobject]@{ PackagePath = $fx.PackagePath; SuggestedFixups = @()
                                     Findings = @(Get-MsixHeuristicFinding -PackagePath $fx.PackagePath 6>$null | Where-Object Category -eq 'NestedPackage') }
        $log = Invoke-MsixAutoFixFromAnalysis -Report $report -PackagePath $fx.PackagePath -OutputPath $out -SkipSigning -Confirm:$false 6>&1 | Out-String -Width 4096
        $log | Should -Match "Nested package 'App\\redist\\VCLibs\.appx' has no shell extension to merge"

        $files = Get-PayloadPath $out
        $files | Should -Contain 'App\menu\Ext\My File.dll' -Because 'the name is decoded'
        $files | Should -Contain 'App\menu\Two.dll'
        $files | Should -Contain 'App\redist\VCLibs.appx'
        $files | Should -Not -Contain 'App\menu\One.msix'
        $files | Should -Not -Contain 'App\menu\Two.msix'
        @($files | Where-Object { $_ -match '%20|crt\.dll' }) | Should -BeNullOrEmpty

        # The declarations go to the application that starts the same program, else to the first one.
        Get-ShellDeclaration $out | Sort-Object | Should -Be @(
            'First windows.comServer aaaaaaaa-0000-0000-0000-000000000002 App\menu\Two.dll'
            'First windows.fileExplorerContextMenus aaaaaaaa-0000-0000-0000-000000000002'
            'Second windows.comServer aaaaaaaa-0000-0000-0000-000000000001 App\menu\Ext\My File.dll'
            'Second windows.fileExplorerContextMenus aaaaaaaa-0000-0000-0000-000000000001'
        )
    }

    It 'skips what the outer package already declares, and says when a server is missing' {
        $inner = New-NestedPackageContent -Name 'Nested.One' -Clsid 'aaaaaaaa-0000-0000-0000-000000000001' -Dll 'One.dll'
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'twice.msix') -ManifestXml $script:TwoApps -Executable 'App\first.exe' -Files @(
            @{ Path = 'App\second.exe'; Bytes = [byte[]](0x4D, 0x5A) }
            @{ Path = 'App\a\One.msix'; Bytes = $inner }
            @{ Path = 'App\b\One.msix'; Bytes = $inner }
        )
        $out = Join-Path $TestDrive 'twice-fixed.msix'
        (Import-MsixSparseShellExtension -PackagePath $fx.PackagePath -NestedPackagePath 'App\a\One.msix' -OutputPath $out -SkipSigning -Confirm:$false 6>$null).ExtensionsMerged | Should -Be 2
        $log = Import-MsixSparseShellExtension -PackagePath $out -NestedPackagePath 'App\b\One.msix' -SkipSigning -Confirm:$false 6>&1 | Out-String -Width 4096
        $log | Should -Match 'windows\.comServer for aaaaaaaa-0000-0000-0000-000000000001 is already declared'
        $log | Should -Match 'no declaration that the outer package needs'
        @(Get-ShellDeclaration $out).Count | Should -Be 2

        Mock -ModuleName MSIX _MsixExpandPackageZip {
            Set-Content -LiteralPath (Join-Path $Destination 'AppxManifest.xml') -Value ('<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10">' +
                '<Applications><Application Id="I" Executable="app.exe"><Extensions><com:Extension Category="windows.comServer"><com:ComServer><com:SurrogateServer>' +
                '<com:Class Id="aaaaaaaa-0000-0000-0000-000000000009" Path="gone.dll" ThreadingModel="STA"/></com:SurrogateServer></com:ComServer></com:Extension></Extensions></Application></Applications></Package>')
        }
        Mock -ModuleName MSIX Save-MsixManifest { }
        $log = Import-MsixSparseShellExtension -PackagePath $fx.PackagePath -NestedPackagePath 'App\a\One.msix' -OutputPath (Join-Path $TestDrive 'gone.msix') -SkipSigning -Confirm:$false 6>&1 | Out-String -Width 4096
        $log | Should -Match "'App\\a\\gone\.dll', the server of COM class aaaaaaaa-0000-0000-0000-000000000009, is not in the package"
    }

    It 'the finding lists every nested package with its path' {
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'four.msix') -Files @(
            foreach ($n in 1..4) { @{ Path = "App\n$n\Nested.msix"; Bytes = New-NestedPackageContent -Name "Nested.N$n" -Clsid "aaaaaaaa-0000-0000-0000-00000000000$n" -Dll "n$n.dll" } })
        $finding = Get-MsixHeuristicFinding -PackagePath $fx.PackagePath 6>$null | Where-Object Category -eq 'NestedPackage'
        @($finding.NestedPackages.Path | Sort-Object) | Should -Be @('App\n1\Nested.msix', 'App\n2\Nested.msix', 'App\n3\Nested.msix', 'App\n4\Nested.msix')
        $plan = Invoke-MsixAutoFixFromAnalysis -PackagePath $fx.PackagePath -DryRun 6>$null -Report ([pscustomobject]@{
            PackagePath = $fx.PackagePath; Findings = @($finding); SuggestedFixups = @() })
        @($plan.Plan | Where-Object Stage -eq 'ImportSparseShellExtension').Count | Should -Be 1
    }
}

Describe 'Extracting a nested package stays inside its folder' -Tag 'Security' {

    It 'refuses a file name that points outside, encoded or not: <Entry>' -ForEach @(
        @{ Entry = '../outside.txt' }, @{ Entry = '..%5Coutside.txt' }, @{ Entry = 'a/%2E%2E/%2E%2E/outside.txt' }
    ) {
        $work = Join-Path $TestDrive ([guid]::NewGuid().ToString('N'))
        $null = New-Item -ItemType Directory -Path "$work\target" -Force
        $zip = [IO.Compression.ZipFile]::Open("$work\bad.msix", 'Create')
        $writer = New-Object -TypeName IO.StreamWriter -ArgumentList $zip.CreateEntry($Entry).Open()
        $writer.Write('x'); $writer.Dispose(); $zip.Dispose()
        { & (Get-Module MSIX) { param($p, $d) _MsixExpandPackageZip -Path $p -Destination $d } "$work\bad.msix" "$work\target" } | Should -Throw '*points outside the package*'
        "$work\outside.txt" | Should -Not -Exist
    }
}
