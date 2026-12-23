BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')

    function script:New-TestPe {
        <#
        Builds a minimal PE image in memory: headers, a .text section of
        -Padding bytes (starting with -Text when given), then an .rdata section
        that holds the import and delay-import tables. A -Padding past 8 MB puts
        the import names where the old 8 MB prefix scan never looked.
        #>
        param(
            [ValidateSet('x64', 'x86', 'arm64')][string]$Machine = 'x64',
            [string[]]$Imports = @(),
            [string[]]$DelayImports = @(),
            [long]$Padding = 0x200,
            [string]$Text,
            [switch]$VaDelay
        )
        $plus      = $Machine -ne 'x86'
        $machineId = @{ x64 = 0x8664; x86 = 0x014C; arm64 = 0xAA64 }[$Machine]
        $imageBase = if ($plus) { 0x140000000L } else { 0x400000L }
        $textRaw   = [long]([math]::Ceiling([math]::Max($Padding, 1) / 0x200) * 0x200)
        $rdataVa   = 0x1000L + [long]([math]::Ceiling($textRaw / 0x1000) * 0x1000)

        # .rdata: import descriptors, delay descriptors, one zero thunk, then the names.
        $delAt   = 20 * ($Imports.Count + 1)
        $thunkAt = $delAt + 32 * ($DelayImports.Count + 1)
        $rdata   = [IO.MemoryStream]::new()
        $w       = [IO.BinaryWriter]::new($rdata)
        $rdata.SetLength($thunkAt + 16)
        $rdata.Position = $thunkAt + 16
        $nameRva = @(foreach ($n in @($Imports) + @($DelayImports)) {
            $rdataVa + $rdata.Position
            $w.Write([Text.Encoding]::ASCII.GetBytes($n))
            $w.Write([byte]0)
        })
        for ($i = 0; $i -lt $Imports.Count; $i++) {
            $rdata.Position = 20 * $i
            $w.Write([uint32]($rdataVa + $thunkAt))   # OriginalFirstThunk
            $w.Write([uint64]0)                       # TimeDateStamp, ForwarderChain
            $w.Write([uint32]$nameRva[$i])            # Name
            $w.Write([uint32]($rdataVa + $thunkAt))   # FirstThunk
        }
        for ($j = 0; $j -lt $DelayImports.Count; $j++) {
            $rdata.Position = $delAt + 32 * $j
            $rva = [long]$nameRva[$Imports.Count + $j]
            if ($VaDelay) { $w.Write([uint32]0); $w.Write([uint32]($imageBase + $rva)) }
            else          { $w.Write([uint32]1); $w.Write([uint32]$rva) }
            $w.Write([uint32]0)                       # ModuleHandleRVA
            $w.Write([uint32]($rdataVa + $thunkAt))   # ImportAddressTableRVA
            $w.Write([uint32]($rdataVa + $thunkAt))   # ImportNameTableRVA
            $w.Write([uint32]0); $w.Write([uint32]0); $w.Write([uint32]0)
        }
        $w.Flush()
        $rdataLen = $rdata.Length
        $rdataRaw = [long]([math]::Ceiling($rdataLen / 0x200) * 0x200)

        $file = [IO.MemoryStream]::new()
        $h    = [IO.BinaryWriter]::new($file)
        $file.SetLength(0x400 + $textRaw + $rdataRaw)
        $h.Write([byte[]](0x4D, 0x5A))
        $file.Position = 0x3C; $h.Write([uint32]0x40)
        $file.Position = 0x40; $h.Write([byte[]](0x50, 0x45, 0, 0))
        # COFF header
        $h.Write([uint16]$machineId); $h.Write([uint16]2); $h.Write([uint32]0); $h.Write([uint64]0)
        $h.Write([uint16]$(if ($plus) { 240 } else { 224 })); $h.Write([uint16]0x0022)
        # Optional header
        $h.Write([uint16]$(if ($plus) { 0x20B } else { 0x10B })); $h.Write([uint16]14)
        $h.Write([uint32]$textRaw); $h.Write([uint32]$rdataRaw); $h.Write([uint32]0)
        $h.Write([uint32]0x1000); $h.Write([uint32]0x1000)
        if ($plus) { $h.Write([uint64]$imageBase) } else { $h.Write([uint32]$rdataVa); $h.Write([uint32]$imageBase) }
        $h.Write([uint32]0x1000); $h.Write([uint32]0x200)
        $h.Write([uint16]6); $h.Write([uint16]0); $h.Write([uint32]0); $h.Write([uint16]6); $h.Write([uint16]0)
        $h.Write([uint32]0)
        $h.Write([uint32]($rdataVa + [long]([math]::Ceiling($rdataRaw / 0x1000) * 0x1000)))
        $h.Write([uint32]0x400); $h.Write([uint32]0)
        $h.Write([uint16]3); $h.Write([uint16]0x8160)
        for ($k = 0; $k -lt 4; $k++) { if ($plus) { $h.Write([uint64]0x100000) } else { $h.Write([uint32]0x100000) } }
        $h.Write([uint32]0); $h.Write([uint32]16)
        for ($d = 0; $d -lt 16; $d++) {
            if ($d -eq 1 -and $Imports.Count)           { $h.Write([uint32]$rdataVa); $h.Write([uint32]$delAt) }
            elseif ($d -eq 13 -and $DelayImports.Count) { $h.Write([uint32]($rdataVa + $delAt)); $h.Write([uint32](32 * ($DelayImports.Count + 1))) }
            else                                        { $h.Write([uint64]0) }
        }
        # Section table
        foreach ($s in @(
            @{ Name = '.text';  VSize = $Padding;  Va = 0x1000;   Raw = $textRaw;  Ptr = 0x400 }
            @{ Name = '.rdata'; VSize = $rdataLen; Va = $rdataVa; Raw = $rdataRaw; Ptr = 0x400 + $textRaw }
        )) {
            $nb = [byte[]]::new(8)
            [Text.Encoding]::ASCII.GetBytes($s.Name).CopyTo($nb, 0)
            $h.Write($nb)
            $h.Write([uint32]$s.VSize); $h.Write([uint32]$s.Va); $h.Write([uint32]$s.Raw); $h.Write([uint32]$s.Ptr)
            $h.Write([uint64]0); $h.Write([uint32]0); $h.Write([uint32]0x40000040)
        }
        if ($Text) { $file.Position = 0x400; $h.Write([Text.Encoding]::ASCII.GetBytes($Text)) }
        $file.Position = 0x400 + $textRaw
        $h.Write($rdata.ToArray())
        $h.Flush()
        return , $file.ToArray()
    }

    function script:Add-TestFile {
        param([string]$Root, [string]$Path, [byte[]]$Bytes)
        $full = Join-Path -Path $Root -ChildPath $Path
        New-Item -ItemType Directory -Path (Split-Path -Path $full -Parent) -Force | Out-Null
        [IO.File]::WriteAllBytes($full, $Bytes)
    }

    function script:New-TestRedist {
        # A VC redist folder of synthetic release DLLs: @{ x64 = 'vcruntime140.dll', ... }.
        # -Imports @{ 'x64|msvcp140.dll' = 'VCRUNTIME140.dll', ... } gives a DLL imports of its own,
        # as the real redistributable has (x64 msvcp140.dll imports VCRUNTIME140_1.dll).
        param([string]$Root, [hashtable]$Dlls, [hashtable]$Imports = @{})
        foreach ($arch in $Dlls.Keys) {
            foreach ($name in $Dlls[$arch]) {
                $own = @($Imports["$arch|$name"] | Where-Object { $_ })
                Add-TestFile -Root $Root -Path "$arch\$name" -Bytes (New-TestPe -Machine $arch -Imports $own)
            }
        }
        $Root
    }

    # What the real 14.51 redistributable DLLs import themselves (read from their import tables).
    $script:RealRedistImports = @{
        'x64|msvcp140.dll'             = 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll'
        'x64|msvcp140_atomic_wait.dll' = 'MSVCP140.dll', 'VCRUNTIME140_1.dll', 'VCRUNTIME140.dll'
        'x64|vcruntime140_1.dll'       = 'VCRUNTIME140.dll'
        'x64|mfc140u.dll'              = 'VCRUNTIME140_1.dll', 'VCRUNTIME140.dll', 'ODBC32.dll', 'WINMM.dll'
        'x64|mfcm140u.dll'             = 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll', 'mfc140u.dll', 'mscoree.dll'
        'x86|msvcp140.dll'             = 'VCRUNTIME140.dll'
        'x86|mfc140u.dll'              = 'VCRUNTIME140.dll', 'ODBC32.dll', 'WINMM.dll'
    }

    $script:TestManifest = @'
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
         xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
         IgnorableNamespaces="uap rescap">
  <Identity Name="MSIX.VcRuntimeTest" Publisher="CN=MSIX Test" Version="1.0.0.0" ProcessorArchitecture="ARCH" />
  <Properties><DisplayName>VC</DisplayName><PublisherDisplayName>Test</PublisherDisplayName><Logo>logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.19041.0" /></Dependencies>
  <Resources><Resource Language="en-us" /></Resources>
  <Applications>
    <Application Id="App" Executable="EXE" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="VC" Description="VC" BackgroundColor="transparent" Square150x150Logo="logo.png" Square44x44Logo="logo.png" />
    </Application>
  </Applications>
  <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
</Package>
'@

    function script:Invoke-TestBundle {
        <#
        Runs Add-MsixVcRuntimeBundle against an in-memory "package" with MakeAppx
        mocked: unpack lays -Files into the workspace, pack records what the
        workspace holds (relative path -> PE architecture). Default mocks only,
        no ParameterFilter (Pester 6 has no fallback for a filtered mock).
        #>
        param([hashtable]$Files, [string]$Executable, [string]$Arch = 'x64', [string]$Source)
        $pkg = Join-Path -Path $TestDrive -ChildPath ("in-{0}.msix" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
        [IO.File]::WriteAllBytes($pkg, [byte[]](0x50, 0x4B))
        $manifest = $script:TestManifest.Replace('ARCH', $Arch).Replace('EXE', $Executable)
        InModuleScope -ModuleName MSIX -Parameters @{ Files = $Files; Manifest = $manifest; Pkg = $pkg; Src = $Source } -ScriptBlock {
            param($Files, $Manifest, $Pkg, $Src)
            $script:VcTestFiles    = $Files
            $script:VcTestManifest = $Manifest
            $script:VcTestPacked   = $null
            Mock Get-MsixToolsRoot { 'C:\fake-tools' }
            Mock Assert-MsixProcessSuccess {}
            Mock Invoke-MsixProcess {
                $d = $ArgumentList[[array]::IndexOf($ArgumentList, '/d') + 1]
                $p = $ArgumentList[[array]::IndexOf($ArgumentList, '/p') + 1]
                if ($ArgumentList[0] -eq 'unpack') {
                    [IO.File]::WriteAllText((Join-Path -Path $d -ChildPath 'AppxManifest.xml'), $script:VcTestManifest)
                    foreach ($k in $script:VcTestFiles.Keys) {
                        $full = Join-Path -Path $d -ChildPath $k
                        New-Item -ItemType Directory -Path (Split-Path -Path $full -Parent) -Force | Out-Null
                        [IO.File]::WriteAllBytes($full, [byte[]]$script:VcTestFiles[$k])
                    }
                } elseif ($ArgumentList[0] -eq 'pack') {
                    $packed = @{}
                    foreach ($f in Get-ChildItem -LiteralPath $d -Recurse -File) {
                        $packed[$f.FullName.Substring($d.Length + 1)] = _GetPeArchitecture -Path $f.FullName
                    }
                    $script:VcTestPacked = $packed
                    [IO.File]::WriteAllBytes($p, [byte[]](0x50, 0x4B))
                }
                [pscustomobject]@{ ExitCode = 0; StdOut = ''; StdErr = '' }
            }
            $out  = [IO.Path]::ChangeExtension($Pkg, '.out.msix')
            $info = $null
            $r    = Add-MsixVcRuntimeBundle -PackagePath $Pkg -SourceFolder $Src -OutputPath $out -SkipSigning -InformationVariable info
            [pscustomobject]@{
                Result = $r
                Packed = $script:VcTestPacked
                Log    = @($info | ForEach-Object { "$_" })
            }
        }
    }
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# VC++ runtime bundling, top-500 WinGet sweep 2026-11-27
# -----------------------------------------------------------------------------
# 1. Imports past 8 MB were never seen. _GetPeImports string-scanned only the
#    first 8 MB of a file; Plex's 37 MB PlexMediaServer.dll names CONCRT140.dll
#    at 33.3 MB, so concrt140.dll was not bundled and Plex stopped at "CONCRT140.dll
#    was not found". The same scan reported DLL names that were only text
#    (ucrtbase.dll in System.Private.CoreLib.dll, Electrum, TortoiseGit).
# 2. The debug CRT aborted the whole bundle. Erlang/OTP's beam.debug.smp.dll
#    imports ucrtbased.dll / vcruntime140d.dll / msvcp140d.dll /
#    vcruntime140_1d.dll, which no redist folder holds (not redistributable),
#    so "Only 3 of 7 ... found" threw and erl.exe shipped with no runtime.
# 3. DLLs were picked by the package architecture, not the importer's: an x86
#    package with x64 programs looked for an x86 vcruntime140_1.dll, which does
#    not exist (Python Launcher, IPEVO Visualizer).
# Follow-up, 2026-11-28:
# 4. Known-list gaps: TortoiseGitProc.exe imports MSVCP140_ATOMIC_WAIT.dll and
#    Paint.NET's DdsFileTypePlusIO_x64.dll VCOMP140.DLL; neither name was known,
#    so neither was ever bundled (nor mfcm140u, vccorlib140, vcamp140, ...).
# 5. Helper programs: only the first executable's folder got the runtime, so
#    Erlang/OTP's lib\os_mon\priv\bin\*.exe, Install.exe and erl_call.exe kept
#    relying on the VC++ redistributable.
# 6. The runtime's own imports: x64 msvcp140.dll imports vcruntime140_1.dll and
#    mfcm140u.dll imports mfc140u.dll; a program that imports only the first
#    got a runtime that could not load.
# =============================================================================

Describe 'PE import reader (_GetPeImports)' -Tag 'VcRuntime' {

    It 'finds an import whose name lies past the first 8 MB (Plex: CONCRT140.dll at 33 MB)' {
        $bytes = New-TestPe -Imports 'KERNEL32.dll', 'CONCRT140.dll', 'VCRUNTIME140.dll' -Padding 9MB
        $path  = Join-Path -Path $TestDrive -ChildPath 'PlexMediaServer.dll'
        [IO.File]::WriteAllBytes($path, $bytes)
        # The old reader looked at the first 8 MB only: the names must lie beyond it.
        [Text.Encoding]::ASCII.GetString($bytes).IndexOf('CONCRT140.dll') | Should -BeGreaterThan 8MB

        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names | Should -Be @('KERNEL32.dll', 'CONCRT140.dll', 'VCRUNTIME140.dll')
    }

    It 'reads the delay-import table as well' {
        $path = Join-Path -Path $TestDrive -ChildPath 'delay.dll'
        [IO.File]::WriteAllBytes($path, (New-TestPe -Imports 'KERNEL32.dll' -DelayImports 'MSVCP140.dll'))
        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names | Should -Be @('KERNEL32.dll', 'MSVCP140.dll')
    }

    It 'reads an old VA-based delay descriptor of a 32-bit file' {
        $path = Join-Path -Path $TestDrive -ChildPath 'vc6delay.dll'
        [IO.File]::WriteAllBytes($path, (New-TestPe -Machine x86 -DelayImports 'VCRUNTIME140.dll' -VaDelay))
        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names | Should -Be @('VCRUNTIME140.dll')
    }

    It 'does not report a DLL name that is only text in the file' {
        $path = Join-Path -Path $TestDrive -ChildPath 'corelib.dll'
        [IO.File]::WriteAllBytes($path, (New-TestPe -Imports 'KERNEL32.dll' -Text 'LoadLibrary("ucrtbase.dll") vcruntime140.dll'))
        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names | Should -Be @('KERNEL32.dll')
    }

    It 'returns nothing for a PE without an import table' {
        $path = Join-Path -Path $TestDrive -ChildPath 'resources.dll'
        [IO.File]::WriteAllBytes($path, (New-TestPe))
        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names.Count | Should -Be 0
    }

    It 'scans the WHOLE file when it is not a readable PE' {
        $bytes = [byte[]]::new(9MB + 64)
        $bytes[0] = 0x4D; $bytes[1] = 0x5A
        $tag = [Text.Encoding]::ASCII.GetBytes('vcruntime140.dll')
        [Array]::Copy($tag, 0, $bytes, 9MB, $tag.Length)
        $path = Join-Path -Path $TestDrive -ChildPath 'notape.dll'
        [IO.File]::WriteAllBytes($path, $bytes)
        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names | Should -Be @('vcruntime140.dll')
    }

    It 'finds a name split across two read blocks of the whole-file scan' {
        $bytes = [byte[]]::new(5MB)
        $bytes[0] = 0x4D; $bytes[1] = 0x5A
        $tag = [Text.Encoding]::ASCII.GetBytes('msvcp140.dll')
        [Array]::Copy($tag, 0, $bytes, 4MB - 5, $tag.Length)
        $path = Join-Path -Path $TestDrive -ChildPath 'split.dll'
        [IO.File]::WriteAllBytes($path, $bytes)
        $names = @(InModuleScope -ModuleName MSIX -Parameters @{ P = $path } -ScriptBlock { param($P) _GetPeImports -Path $P })
        $names | Should -Be @('msvcp140.dll')
    }
}

Describe 'Get-MsixVcRuntimeReference per importer' -Tag 'VcRuntime' {

    BeforeAll {
        $script:Ws = Join-Path -Path $TestDrive -ChildPath 'ws'
        Add-TestFile -Root $script:Ws -Path 'VFS\App\app.exe'          -Bytes (New-TestPe -Imports 'KERNEL32.dll', 'VCRUNTIME140.dll', 'MSVCP140.dll')
        Add-TestFile -Root $script:Ws -Path 'VFS\App\beam.debug.dll'   -Bytes (New-TestPe -Imports 'ucrtbased.dll', 'VCRUNTIME140D.dll', 'VCRUNTIME140.dll')
        Add-TestFile -Root $script:Ws -Path 'VFS\App\x86\helper.exe'   -Bytes (New-TestPe -Machine x86 -Imports 'VCRUNTIME140.dll')
        Add-TestFile -Root $script:Ws -Path 'VFS\App\vcruntime140.dll' -Bytes (New-TestPe -Imports 'KERNEL32.dll')
        $script:R = Get-MsixVcRuntimeReference -PackagePath (Join-Path -Path $TestDrive -ChildPath 'none.msix') -WorkspacePath $script:Ws
    }

    It 'records every import with the importing file and its architecture' {
        $row = @($script:R.Imports | Where-Object { $_.File -eq 'VFS\App\x86\helper.exe' })
        $row.Count           | Should -Be 1
        $row[0].Name         | Should -Be 'vcruntime140.dll'
        $row[0].Architecture | Should -Be 'x86'
        $row[0].IsExecutable | Should -BeTrue
    }

    It 'counts a bundled DLL only for programs of its own architecture' {
        # The package ships an x64 vcruntime140.dll: the x64 importers are served,
        # the x86 helper is not.
        $script:R.Missing | Should -Contain 'vcruntime140.dll'
        @($script:R.MissingImports | Where-Object { $_.Name -eq 'vcruntime140.dll' } | ForEach-Object { $_.File }) |
            Should -Be @('VFS\App\x86\helper.exe')
    }

    It 'lists the debug CRT it found as MissingDebug' {
        $script:R.Missing      | Should -Be @('msvcp140.dll', 'ucrtbased.dll', 'vcruntime140.dll', 'vcruntime140d.dll')
        $script:R.MissingDebug | Should -Be @('ucrtbased.dll', 'vcruntime140d.dll')
    }
}

Describe 'VC runtime copy plan (_MsixPlanVcRuntimeCopy)' -Tag 'VcRuntime' {

    BeforeAll {
        function script:Get-TestPlan {
            param([object[]]$Rows, [string]$Arch, [string]$Folder, [string]$Workspace)
            InModuleScope -ModuleName MSIX -Parameters @{ Rows = $Rows; Arch = $Arch; Folder = $Folder; Ws = $Workspace } -ScriptBlock {
                param($Rows, $Arch, $Folder, $Ws)
                _MsixPlanVcRuntimeCopy -Imports $Rows -MissingImports $Rows -Architecture $Arch -ExecutableFolder $Folder -WorkspacePath $Ws
            }
        }
        function script:New-TestRow {
            param([string]$Name, [string]$File, [string]$Arch = 'x64')
            [pscustomobject]@{ Name = $Name; File = $File; Architecture = $Arch; IsExecutable = $File.EndsWith('.exe') }
        }
        $script:Empty = Join-Path -Path $TestDrive -ChildPath 'empty'
        New-Item -ItemType Directory -Path $script:Empty -Force | Out-Null
    }

    It 'never plans the debug CRT and names the files that import it' {
        $rows = @(
            New-TestRow 'vcruntime140.dll'  'VFS\Erl\bin\erl.exe'
            New-TestRow 'ucrtbased.dll'     'VFS\Erl\bin\beam.debug.smp.dll'
            New-TestRow 'vcruntime140d.dll' 'VFS\Erl\bin\beam.debug.smp.dll'
        )
        $plan = Get-TestPlan -Rows $rows -Arch x64 -Folder 'VFS\Erl\bin' -Workspace $script:Empty
        @($plan.Copies | ForEach-Object { "$($_.Name)|$($_.Architecture)|$($_.Folder)" }) | Should -Be @('vcruntime140.dll|x64|VFS\Erl\bin')
        @($plan.Warnings).Count | Should -Be 1
        $plan.Warnings[0] | Should -Match 'Debug VC\+\+ runtime not bundled: ucrtbased\.dll, vcruntime140d\.dll\.'
        $plan.Warnings[0] | Should -Match 'beam\.debug\.smp\.dll'
    }

    It 'gives the x64 programs of an x86 package x64 DLLs, next to them' {
        $rows = @(
            New-TestRow 'vcruntime140.dll'   'VFS\App\app.exe' x86
            New-TestRow 'vcruntime140.dll'   'VFS\App\x64\tool.exe'
            New-TestRow 'vcruntime140_1.dll' 'VFS\App\x64\tool.exe'
            New-TestRow 'msvcp140.dll'       'VFS\App\x64\plugin.dll'
        )
        $plan = Get-TestPlan -Rows $rows -Arch x86 -Folder 'VFS\App' -Workspace $script:Empty
        # Sorted on both sides: '_' and '.' order differently under ICU and NLS.
        @($plan.Copies | ForEach-Object { "$($_.Name)|$($_.Architecture)|$($_.Folder)" } | Sort-Object) | Should -Be @(@(
            'vcruntime140.dll|x86|VFS\App'
            'msvcp140.dll|x64|VFS\App\x64'
            'vcruntime140.dll|x64|VFS\App\x64'
            'vcruntime140_1.dll|x64|VFS\App\x64'
        ) | Sort-Object)
        @($plan.Warnings).Count | Should -Be 0
    }

    It 'keeps a second architecture out of the main program''s folder' {
        $rows = @(
            New-TestRow 'vcruntime140.dll'   'VFS\App\app.exe' x86
            New-TestRow 'vcruntime140.dll'   'VFS\App\app64.exe'
            New-TestRow 'vcruntime140_1.dll' 'VFS\App\app64.exe'
        )
        $plan = Get-TestPlan -Rows $rows -Arch x86 -Folder 'VFS\App' -Workspace $script:Empty
        @($plan.Copies | ForEach-Object { "$($_.Name)|$($_.Architecture)|$($_.Folder)" }) | Should -Be @('vcruntime140.dll|x86|VFS\App')
        ($plan.Warnings -join "`n") | Should -Match "x64 VC runtime not bundled in 'VFS\\App'"
        ($plan.Warnings -join "`n") | Should -Match 'app64\.exe'
    }

    It 'reports arm64 importers instead of bundling for them' {
        $rows = @(
            New-TestRow 'vcruntime140.dll' 'VFS\App\app.exe'
            New-TestRow 'vcruntime140.dll' 'VFS\App\arm64\ext.dll' arm64
        )
        $plan = Get-TestPlan -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $script:Empty
        @($plan.Copies | ForEach-Object { "$($_.Name)|$($_.Architecture)|$($_.Folder)" }) | Should -Be @('vcruntime140.dll|x64|VFS\App')
        ($plan.Warnings -join "`n") | Should -Match 'arm64 VC runtime not bundled .*ext\.dll'
    }

    It 'never overwrites a DLL the package already has' {
        $ws = Join-Path -Path $TestDrive -ChildPath 'held'
        Add-TestFile -Root $ws -Path 'VFS\App\vcruntime140.dll' -Bytes (New-TestPe -Machine x86)
        $rows = @(
            New-TestRow 'vcruntime140.dll' 'VFS\App\app.exe'
            New-TestRow 'msvcp140.dll'     'VFS\App\app.exe'
        )
        $plan = Get-TestPlan -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $ws
        @($plan.Copies | ForEach-Object { "$($_.Name)|$($_.Architecture)|$($_.Folder)" }) | Should -Be @('msvcp140.dll|x64|VFS\App')
        ($plan.Warnings -join "`n") | Should -Match "already holds vcruntime140\.dll \(x86\)"
    }
}

Describe 'Add-MsixVcRuntimeBundle (MakeAppx mocked)' -Tag 'VcRuntime' {

    It 'bundles the release runtime and only warns about the debug CRT (Erlang/OTP)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-erl') -Dlls @{
            x64 = 'vcruntime140.dll', 'vcruntime140_1.dll', 'msvcp140.dll'
            x86 = 'vcruntime140.dll', 'msvcp140.dll'
        }
        $files = @{
            'VFS\ProgramFilesX64\Erl\bin\erl.exe'            = (New-TestPe -Imports 'KERNEL32.dll', 'VCRUNTIME140.dll')
            'VFS\ProgramFilesX64\Erl\bin\beam.smp.dll'       = (New-TestPe -Imports 'MSVCP140.dll', 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')
            'VFS\ProgramFilesX64\Erl\bin\beam.debug.smp.dll' = (New-TestPe -Imports 'MSVCP140D.dll', 'ucrtbased.dll', 'VCRUNTIME140D.dll', 'VCRUNTIME140_1D.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable 'VFS\ProgramFilesX64\Erl\bin\erl.exe' -Source $src

        @($run.Result.Bundled | Sort-Object) | Should -Be @(@('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') | Sort-Object)
        foreach ($n in 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') {
            $run.Packed["VFS\ProgramFilesX64\Erl\bin\$n"] | Should -Be 'x64'
        }
        @($run.Packed.Keys | Where-Object { $_ -match '(?i)(ucrtbased|140d|140_1d)\.dll$' }).Count | Should -Be 0
        @($run.Result.Warnings).Count | Should -Be 1
        $run.Result.Warnings[0] | Should -Match 'Debug VC\+\+ runtime not bundled: msvcp140d\.dll, ucrtbased\.dll, vcruntime140_1d\.dll, vcruntime140d\.dll\.'
        $run.Result.Warnings[0] | Should -Match 'beam\.debug\.smp\.dll'
        ($run.Log -join "`n") | Should -Match '\[Warning\] Debug VC\+\+ runtime not bundled'
    }

    It 'leaves the package alone when only the debug CRT is missing' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-dbg') -Dlls @{ x64 = 'vcruntime140.dll' }
        $files = @{
            'VFS\App\app.exe'       = (New-TestPe -Imports 'KERNEL32.dll')
            'VFS\App\app.debug.exe' = (New-TestPe -Imports 'VCRUNTIME140D.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable 'VFS\App\app.exe' -Source $src
        $run.Result | Should -BeNullOrEmpty
        $run.Packed | Should -BeNullOrEmpty
        ($run.Log -join "`n") | Should -Match '\[Warning\] Debug VC\+\+ runtime not bundled: vcruntime140d\.dll'
    }

    It 'bundles concrt140.dll imported past the first 8 MB (Plex)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-plex') -Dlls @{ x64 = 'vcruntime140.dll', 'concrt140.dll' }
        $files = @{
            'VFS\ProgramFilesX64\Plex\Plex.exe'            = (New-TestPe -Imports 'KERNEL32.dll', 'VCRUNTIME140.dll')
            'VFS\ProgramFilesX64\Plex\PlexMediaServer.dll' = (New-TestPe -Imports 'CONCRT140.dll' -Padding 9MB)
        }
        $run = Invoke-TestBundle -Files $files -Executable 'VFS\ProgramFilesX64\Plex\Plex.exe' -Source $src
        $run.Result.Bundled | Should -Be @('concrt140.dll', 'vcruntime140.dll')
        $run.Packed['VFS\ProgramFilesX64\Plex\concrt140.dll'] | Should -Be 'x64'
    }

    It 'gives x64 programs of an x86 package the x64 runtime (vcruntime140_1.dll)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-mixed') -Dlls @{
            x64 = 'vcruntime140.dll', 'vcruntime140_1.dll'
            x86 = 'vcruntime140.dll'
        }
        $files = @{
            'VFS\ProgramFilesX86\App\app.exe'      = (New-TestPe -Machine x86 -Imports 'VCRUNTIME140.dll')
            'VFS\ProgramFilesX86\App\x64\tool.exe' = (New-TestPe -Imports 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable 'VFS\ProgramFilesX86\App\app.exe' -Arch x86 -Source $src
        $run.Result.Architecture | Should -Be 'x86'
        $run.Packed['VFS\ProgramFilesX86\App\vcruntime140.dll']       | Should -Be 'x86'
        $run.Packed['VFS\ProgramFilesX86\App\x64\vcruntime140.dll']   | Should -Be 'x64'
        $run.Packed['VFS\ProgramFilesX86\App\x64\vcruntime140_1.dll'] | Should -Be 'x64'
        $run.Packed.ContainsKey('VFS\ProgramFilesX86\App\vcruntime140_1.dll') | Should -BeFalse
    }

    It 'still refuses to pack when the source folder lacks a release DLL (#153)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-short') -Dlls @{ x64 = 'vcruntime140.dll' }
        $files = @{ 'VFS\App\app.exe' = (New-TestPe -Imports 'VCRUNTIME140.dll', 'MSVCP140.dll') }
        { Invoke-TestBundle -Files $files -Executable 'VFS\App\app.exe' -Source $src } |
            Should -Throw -ExpectedMessage '*Missing: msvcp140.dll (x64)*Packing now would ship a package that still fails at launch*'
    }
}

Describe 'VC++ 2015-2026 redistributable names' -Tag 'VcRuntime' {

    BeforeAll {
        function script:Get-TestReference {
            # Get-MsixVcRuntimeReference over a workspace of synthetic PE files: @{ 'rel\path' = bytes }.
            param([hashtable]$Files)
            $ws = Join-Path -Path $TestDrive -ChildPath ("ref-{0}" -f [guid]::NewGuid().ToString('N').Substring(0, 8))
            foreach ($k in $Files.Keys) { Add-TestFile -Root $ws -Path $k -Bytes $Files[$k] }
            Get-MsixVcRuntimeReference -PackagePath (Join-Path -Path $TestDrive -ChildPath 'none.msix') -WorkspacePath $ws
        }
    }

    It 'reports <Name> as a missing release import' -TestCases @(
        @{ Name = 'msvcp140_atomic_wait.dll' }    # TortoiseGitProc.exe, TortoiseGitBlame.exe
        @{ Name = 'vcomp140.dll' }                # Paint.NET's DdsFileTypePlusIO_x64.dll
        @{ Name = 'msvcp140_codecvt_ids.dll' }
        @{ Name = 'vcruntime140_threads.dll' }
        @{ Name = 'vccorlib140.dll' }
        @{ Name = 'mfcm140.dll' }
        @{ Name = 'mfcm140u.dll' }
        @{ Name = 'vcamp140.dll' }
    ) {
        $r = Get-TestReference -Files @{ 'VFS\App\app.exe' = (New-TestPe -Imports 'KERNEL32.dll', $Name.ToUpperInvariant()) }
        $r.Missing      | Should -Be @($Name)
        $r.MissingDebug | Should -BeNullOrEmpty
    }

    It 'reports <Name> as debug CRT, never as a release DLL' -TestCases @(
        @{ Name = 'msvcp140d_atomic_wait.dll' }
        @{ Name = 'msvcp140d_codecvt_ids.dll' }
        @{ Name = 'vcruntime140_threadsd.dll' }
        @{ Name = 'vccorlib140d.dll' }
        @{ Name = 'mfcm140d.dll' }
        @{ Name = 'mfcm140ud.dll' }
        @{ Name = 'vcomp140d.dll' }
        @{ Name = 'vcamp140d.dll' }
    ) {
        $r = Get-TestReference -Files @{ 'VFS\App\app.debug.exe' = (New-TestPe -Imports $Name) }
        $r.Missing      | Should -Be @($Name)
        $r.MissingDebug | Should -Be @($Name)
    }

    It 'counts a copy the vendor ships next to the program (Paint.NET has its own vcomp140.dll)' {
        $app = 'VFS\ProgramFilesX64\Paint.NET'
        $r = Get-TestReference -Files @{
            "$app\paintdotnet.exe"                                  = (New-TestPe -Imports 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')
            "$app\Bundled\DDSFileTypePlus\DdsFileTypePlusIO_x64.dll" = (New-TestPe -Imports 'VCOMP140.DLL', 'KERNEL32.dll')
            "$app\vcomp140.dll"                                     = (New-TestPe -Imports 'KERNEL32.dll')
            "$app\vcruntime140.dll"                                 = (New-TestPe -Imports 'KERNEL32.dll')
            "$app\vcruntime140_1.dll"                               = (New-TestPe -Imports 'VCRUNTIME140.dll')
        }
        @($r.Bundled | ForEach-Object { $_.Name }) | Should -Contain 'vcomp140.dll'
        $r.Missing | Should -BeNullOrEmpty
    }

    It 'reports a helper program whose own folder lacks the runtime, though the first program has it' {
        # Windows looks for a program's DLLs next to the program, not next to the
        # package's first executable. A DLL is served by a copy anywhere in the package.
        $erl = 'VFS\ProgramFilesX64\ErlangOTP'
        $r = Get-TestReference -Files @{
            "$erl\erts-17.1.2\bin\erl.exe"             = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$erl\erts-17.1.2\bin\vcruntime140.dll"    = (New-TestPe -Imports 'KERNEL32.dll')
            "$erl\lib\os_mon-2.3\priv\bin\memsup.exe"  = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$erl\lib\asn1-3.0\priv\lib\asn1rt_nif.dll" = (New-TestPe -Imports 'VCRUNTIME140.dll')
        }
        $r.Missing | Should -Be @('vcruntime140.dll')
        @($r.MissingImports | ForEach-Object { $_.File }) | Should -Be @("$erl\lib\os_mon-2.3\priv\bin\memsup.exe")
    }

    It 'counts a captured redistributable in the VFS system folder of the program''s architecture (Eraser)' {
        # VFS\SystemX64 is System32 for an x64 program and VFS\SystemX86 is SysWOW64 for an x86 one,
        # so Windows finds a converter-captured VC++ redistributable there.
        $r = Get-TestReference -Files @{
            'VFS\ProgramFilesX64\App\app64.exe'   = (New-TestPe -Imports 'VCRUNTIME140.dll', 'MSVCP140.dll')
            'VFS\ProgramFilesX86\App\app32.exe'   = (New-TestPe -Machine x86 -Imports 'VCRUNTIME140.dll')
            'VFS\SystemX64\vcruntime140.dll'      = (New-TestPe -Imports 'KERNEL32.dll')
            'VFS\SystemX64\msvcp140.dll'          = (New-TestPe -Imports 'VCRUNTIME140.dll')
        }
        # The x64 program is served; the x86 one is not (an x64 copy, and not in VFS\SystemX86).
        @($r.MissingImports | ForEach-Object { "$($_.File)|$($_.Name)" }) | Should -Be @('VFS\ProgramFilesX86\App\app32.exe|vcruntime140.dll')
    }
}

Describe 'VC runtime copy plan: helper programs and the runtime chain' -Tag 'VcRuntime' {

    BeforeAll {
        function script:Get-TestPlan2 {
            param([object[]]$Rows, [object[]]$Missing, [string]$Arch, [string]$Folder, [string]$Workspace, [hashtable]$Dependencies = @{})
            if (-not $Missing) { $Missing = $Rows }
            InModuleScope -ModuleName MSIX -Parameters @{ Rows = $Rows; Missing = $Missing; Arch = $Arch; Folder = $Folder; Ws = $Workspace; Deps = $Dependencies } -ScriptBlock {
                param($Rows, $Missing, $Arch, $Folder, $Ws, $Deps)
                _MsixPlanVcRuntimeCopy -Imports $Rows -MissingImports $Missing -Architecture $Arch -ExecutableFolder $Folder -WorkspacePath $Ws -Dependencies $Deps
            }
        }
        function script:New-TestRow2 {
            param([string]$Name, [string]$File, [string]$Arch = 'x64')
            [pscustomobject]@{ Name = $Name; File = $File; Architecture = $Arch; IsExecutable = $File.EndsWith('.exe') }
        }
        function script:Format-TestCopy {
            param($Plan)
            @($Plan.Copies | ForEach-Object { "$($_.Folder)|$($_.Name)|$($_.Architecture)" } | Sort-Object)
        }
        $script:Empty2 = Join-Path -Path $TestDrive -ChildPath 'empty2'
        New-Item -ItemType Directory -Path $script:Empty2 -Force | Out-Null
        # The real redistributable's chain (x64): msvcp140 -> vcruntime140(_1), mfcm140u -> mfc140u, ...
        $script:Deps = @{
            'x64|msvcp140.dll'       = @('vcruntime140.dll', 'vcruntime140_1.dll')
            'x64|vcruntime140_1.dll' = @('vcruntime140.dll')
            'x64|mfc140u.dll'        = @('vcruntime140.dll', 'vcruntime140_1.dll')
            'x64|mfcm140u.dll'       = @('mfc140u.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')
            'x86|msvcp140.dll'       = @('vcruntime140.dll')
        }
    }

    It 'gives each helper program''s folder the runtime its own files import (Erlang/OTP)' {
        $erl  = 'VFS\ProgramFilesX64\ErlangOTP'
        $rows = @(
            New-TestRow2 'vcruntime140.dll'   "$erl\erts-17.1.2\bin\erl.exe"
            New-TestRow2 'msvcp140.dll'       "$erl\erts-17.1.2\bin\beam.smp.dll"
            New-TestRow2 'vcruntime140_1.dll' "$erl\erts-17.1.2\bin\beam.smp.dll"
            New-TestRow2 'vcruntime140.dll'   "$erl\lib\os_mon-2.3\priv\bin\win32sysinfo.exe"
            New-TestRow2 'vcruntime140.dll'   "$erl\lib\os_mon-2.3\priv\bin\nteventlog.exe"
            New-TestRow2 'vcruntime140.dll'   "$erl\Install.exe"
            New-TestRow2 'vcruntime140.dll'   "$erl\lib\erl_interface-3.7.17\bin\erl_call.exe"
            New-TestRow2 'msvcp140.dll'       "$erl\lib\erl_interface-3.7.17\bin\ei_helper.dll"
        )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder "$erl\erts-17.1.2\bin" -Workspace $script:Empty2 -Dependencies $script:Deps
        Format-TestCopy $plan | Should -Be @(@(
            "$erl|vcruntime140.dll|x64"
            "$erl\erts-17.1.2\bin|msvcp140.dll|x64"
            "$erl\erts-17.1.2\bin|vcruntime140.dll|x64"
            "$erl\erts-17.1.2\bin|vcruntime140_1.dll|x64"
            "$erl\lib\erl_interface-3.7.17\bin|msvcp140.dll|x64"        # ei_helper.dll sits next to erl_call.exe
            "$erl\lib\erl_interface-3.7.17\bin|vcruntime140.dll|x64"
            "$erl\lib\erl_interface-3.7.17\bin|vcruntime140_1.dll|x64"  # what msvcp140.dll imports itself
            "$erl\lib\os_mon-2.3\priv\bin|vcruntime140.dll|x64"
        ) | Sort-Object)
        $plan.Warnings | Should -BeNullOrEmpty
    }

    It 'puts a DLL that only a helper program imports next to that helper alone' {
        # The main program does not use MFC; its 5.6 MB mfc140u.dll belongs next to the helper only.
        $rows = @(
            New-TestRow2 'vcruntime140.dll' 'VFS\App\app.exe'
            New-TestRow2 'mfc140u.dll'      'VFS\App\tools\config.exe'
            New-TestRow2 'vcruntime140.dll' 'VFS\App\tools\config.exe'
        )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $script:Empty2
        Format-TestCopy $plan | Should -Be @(@(
            'VFS\App|vcruntime140.dll|x64'
            'VFS\App\tools|mfc140u.dll|x64'
            'VFS\App\tools|vcruntime140.dll|x64'
        ) | Sort-Object)
    }

    It 'adds nothing next to the first executable when only a helper program misses its runtime' {
        $ws = Join-Path -Path $TestDrive -ChildPath 'main-held'
        Add-TestFile -Root $ws -Path 'VFS\App\vcruntime140.dll' -Bytes (New-TestPe)
        $rows = @( New-TestRow2 'vcruntime140.dll' 'VFS\App\tools\tool.exe' )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $ws
        Format-TestCopy $plan | Should -Be @('VFS\App\tools|vcruntime140.dll|x64')
        $plan.Warnings | Should -BeNullOrEmpty
    }

    It 'adds nothing next to a helper program whose folder already has its runtime' {
        $ws = Join-Path -Path $TestDrive -ChildPath 'helper-held'
        Add-TestFile -Root $ws -Path 'VFS\App\tools\vcruntime140.dll' -Bytes (New-TestPe)
        $rows = @(
            New-TestRow2 'vcruntime140.dll' 'VFS\App\app.exe'
            New-TestRow2 'vcruntime140.dll' 'VFS\App\tools\tool.exe'
        )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $ws
        Format-TestCopy $plan | Should -Be @('VFS\App|vcruntime140.dll|x64')
        $plan.Warnings | Should -BeNullOrEmpty
    }

    It 'skips a helper folder where a program of another architecture needs the same DLL' {
        $rows = @(
            New-TestRow2 'vcruntime140.dll' 'VFS\App\app.exe'
            New-TestRow2 'vcruntime140.dll' 'VFS\App\tools\tool64.exe'
            New-TestRow2 'vcruntime140.dll' 'VFS\App\tools\tool32.exe' x86
        )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $script:Empty2
        Format-TestCopy $plan | Should -Be @('VFS\App|vcruntime140.dll|x64')
        $text = $plan.Warnings -join "`n"
        $text | Should -Match "x64 VC runtime not bundled in 'VFS\\App\\tools'.*tool32\.exe \(x86\) needs vcruntime140\.dll"
        $text | Should -Match "x86 VC runtime not bundled in 'VFS\\App\\tools'.*tool64\.exe \(x64\) needs vcruntime140\.dll"
    }

    It 'brings what the runtime imports itself (an x64 program built before vcruntime140_1.dll existed)' {
        # A VS 2017 build imports MSVCP140.dll and VCRUNTIME140.dll only, but the
        # current x64 msvcp140.dll imports VCRUNTIME140_1.dll.
        $rows = @(
            New-TestRow2 'msvcp140.dll'     'VFS\App\app.exe'
            New-TestRow2 'vcruntime140.dll' 'VFS\App\app.exe'
        )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $script:Empty2 -Dependencies $script:Deps
        Format-TestCopy $plan | Should -Be @(@('VFS\App|msvcp140.dll|x64', 'VFS\App|vcruntime140.dll|x64', 'VFS\App|vcruntime140_1.dll|x64') | Sort-Object)
    }

    It 'brings mfc140u.dll with mfcm140u.dll' {
        $rows = @( New-TestRow2 'mfcm140u.dll' 'VFS\App\app.exe' )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $script:Empty2 -Dependencies $script:Deps
        Format-TestCopy $plan | Should -Be @(@('VFS\App|mfc140u.dll|x64', 'VFS\App|mfcm140u.dll|x64', 'VFS\App|vcruntime140.dll|x64', 'VFS\App|vcruntime140_1.dll|x64') | Sort-Object)
    }

    It 'keeps another architecture out of a folder where a file needs that DLL through its runtime' {
        # tool32.exe (x86) imports only vcruntime140.dll; tool64.exe imports only
        # msvcp140.dll, whose x64 copy imports vcruntime140.dll. An x86
        # vcruntime140.dll there would be found by tool64.exe's msvcp140.dll.
        $rows = @(
            New-TestRow2 'vcruntime140.dll' 'VFS\App\app.exe'
            New-TestRow2 'msvcp140.dll'     'VFS\App\tools\tool64.exe'
            New-TestRow2 'vcruntime140.dll' 'VFS\App\tools\tool32.exe' x86
        )
        $plan = Get-TestPlan2 -Rows $rows -Arch x64 -Folder 'VFS\App' -Workspace $script:Empty2 -Dependencies $script:Deps
        @(Format-TestCopy $plan | Where-Object { $_ -like 'VFS\App\tools|*' }) | Should -BeNullOrEmpty
        ($plan.Warnings -join "`n") | Should -Match "x86 VC runtime not bundled in 'VFS\\App\\tools'.*tool64\.exe \(x64\) needs vcruntime140\.dll"
    }
}

Describe 'Reading the redistributable''s own imports (_MsixReadVcRuntimeDependencies)' -Tag 'VcRuntime' {

    It 'maps each runtime DLL to the runtime DLLs it imports, per architecture' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-deps') -Dlls @{
            x64 = 'msvcp140.dll', 'vcruntime140.dll', 'mfcm140u.dll'
            x86 = 'msvcp140.dll'
        } -Imports $script:RealRedistImports
        $deps = InModuleScope -ModuleName MSIX -Parameters @{ Src = $src } -ScriptBlock {
            param($Src)
            _MsixReadVcRuntimeDependencies -Files @(Get-ChildItem -LiteralPath $Src -Recurse -File)
        }
        # Sorted on both sides: '_' and '.' order differently under ICU and NLS.
        @($deps['x64|msvcp140.dll'] | Sort-Object) | Should -Be @(@('vcruntime140.dll', 'vcruntime140_1.dll') | Sort-Object)
        @($deps['x64|mfcm140u.dll'] | Sort-Object) | Should -Be @(@('mfc140u.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') | Sort-Object)
        @($deps['x86|msvcp140.dll']) | Should -Be @('vcruntime140.dll')
        @($deps['x64|vcruntime140.dll']).Count | Should -Be 0
    }
}

Describe 'Add-MsixVcRuntimeBundle: MFC, OpenMP and helper programs (MakeAppx mocked)' -Tag 'VcRuntime' {

    It 'bundles MFC and msvcp140_atomic_wait.dll with their runtime (TortoiseGit)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-tgit') -Dlls @{
            x64 = 'mfc140u.dll', 'msvcp140.dll', 'msvcp140_atomic_wait.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'
            x86 = 'msvcp140.dll', 'vcruntime140.dll'
        } -Imports $script:RealRedistImports
        $bin   = 'VFS\ProgramFilesX64\TortoiseGit\bin'
        $files = @{
            "$bin\TortoiseGitProc.exe" = (New-TestPe -Imports 'MFC140U.dll', 'MSVCP140.dll', 'MSVCP140_ATOMIC_WAIT.dll', 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')
            "$bin\TGitCache.exe"       = (New-TestPe -Imports 'MSVCP140.dll', 'VCRUNTIME140.dll', 'VCRUNTIME140_1.dll')
            "$bin\TortoiseGit32.dll"   = (New-TestPe -Machine x86 -Imports 'MSVCP140.dll', 'VCRUNTIME140.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable "$bin\TortoiseGitProc.exe" -Source $src

        foreach ($n in 'mfc140u.dll', 'msvcp140.dll', 'msvcp140_atomic_wait.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') {
            $run.Packed["$bin\$n"] | Should -Be 'x64'
        }
        # The 32-bit shell extension DLL shares the folder: no x86 runtime there, a warning instead.
        ($run.Result.Warnings -join "`n") | Should -Match 'TortoiseGit32\.dll \(x86\)'
    }

    It 'bundles vcomp140.dll for an OpenMP plugin' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-omp') -Dlls @{ x64 = 'vcomp140.dll', 'vcruntime140.dll' }
        $app   = 'VFS\ProgramFilesX64\App'
        $files = @{
            "$app\app.exe"                = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$app\Plugins\dds\ddsio.dll"  = (New-TestPe -Imports 'VCOMP140.DLL', 'KERNEL32.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable "$app\app.exe" -Source $src
        $run.Packed["$app\vcomp140.dll"] | Should -Be 'x64'
        $run.Packed.ContainsKey("$app\Plugins\dds\vcomp140.dll") | Should -BeFalse
    }

    It 'leaves a package alone that ships its own runtime (Paint.NET)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-pdn') -Dlls @{ x64 = 'vcomp140.dll', 'vcruntime140.dll' }
        $app   = 'VFS\ProgramFilesX64\Paint.NET'
        $files = @{
            "$app\paintdotnet.exe"                                  = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$app\Bundled\DDSFileTypePlus\DdsFileTypePlusIO_x64.dll" = (New-TestPe -Imports 'VCOMP140.DLL')
            "$app\vcomp140.dll"                                     = (New-TestPe -Imports 'KERNEL32.dll')
            "$app\vcruntime140.dll"                                 = (New-TestPe -Imports 'KERNEL32.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable "$app\paintdotnet.exe" -Source $src
        $run.Result | Should -BeNullOrEmpty
        $run.Packed | Should -BeNullOrEmpty
        ($run.Log -join "`n") | Should -Match 'No missing VC runtime DLLs detected'
    }

    It 'gives Erlang/OTP''s helper programs their own copy' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-erl2') -Dlls @{ x64 = 'vcruntime140.dll' }
        $erl   = 'VFS\ProgramFilesX64\ErlangOTP'
        $files = @{
            "$erl\erts-17.1.2\bin\erl.exe"                  = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$erl\lib\os_mon-2.3\priv\bin\win32sysinfo.exe" = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$erl\Install.exe"                              = (New-TestPe -Imports 'VCRUNTIME140.dll')
            "$erl\lib\erl_interface-3.7.17\bin\erl_call.exe" = (New-TestPe -Imports 'VCRUNTIME140.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable "$erl\erts-17.1.2\bin\erl.exe" -Source $src
        foreach ($folder in "$erl\erts-17.1.2\bin", "$erl\lib\os_mon-2.3\priv\bin", $erl, "$erl\lib\erl_interface-3.7.17\bin") {
            $run.Packed["$folder\vcruntime140.dll"] | Should -Be 'x64'
        }
        @($run.Result.Copied).Count | Should -Be 4
    }

    It 'adds the helper copy to a package whose first program already has the runtime' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-rerun') -Dlls @{ x64 = 'vcruntime140.dll' }
        $files = @{
            'VFS\App\app.exe'          = (New-TestPe -Imports 'VCRUNTIME140.dll')
            'VFS\App\vcruntime140.dll' = (New-TestPe -Imports 'KERNEL32.dll')
            'VFS\App\tools\tool.exe'   = (New-TestPe -Imports 'VCRUNTIME140.dll')
        }
        $run = Invoke-TestBundle -Files $files -Executable 'VFS\App\app.exe' -Source $src
        @($run.Result.Copied | ForEach-Object { "$($_.Folder)|$($_.Name)" }) | Should -Be @('VFS\App\tools|vcruntime140.dll')
    }

    It 'brings vcruntime140_1.dll for a program that imports only msvcp140.dll' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-chain') -Dlls @{
            x64 = 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'
        } -Imports $script:RealRedistImports
        $files = @{ 'VFS\App\app.exe' = (New-TestPe -Imports 'MSVCP140.dll', 'VCRUNTIME140.dll') }
        $run = Invoke-TestBundle -Files $files -Executable 'VFS\App\app.exe' -Source $src
        $run.Packed['VFS\App\vcruntime140_1.dll'] | Should -Be 'x64'
        @($run.Result.Bundled | Sort-Object) | Should -Be @(@('msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') | Sort-Object)
    }

    It 'refuses to pack when the source folder lacks a DLL the runtime needs (#153)' {
        $src = New-TestRedist -Root (Join-Path -Path $TestDrive -ChildPath 'redist-nochain') -Dlls @{
            x64 = 'msvcp140.dll', 'vcruntime140.dll'
        } -Imports $script:RealRedistImports
        $files = @{ 'VFS\App\app.exe' = (New-TestPe -Imports 'MSVCP140.dll', 'VCRUNTIME140.dll') }
        { Invoke-TestBundle -Files $files -Executable 'VFS\App\app.exe' -Source $src } |
            Should -Throw -ExpectedMessage '*Missing: vcruntime140_1.dll (x64)*'
    }
}

Describe 'The VC++ runtime that PSF''s own files need' -Tag 'VcRuntime' {
    # Without it the app starts, none of its fixups load, and nobody gets a
    # message (seen in Windows Sandbox).

    It '<Name>' -ForEach @(
        @{ Name = 'a runtime that the package does not hold is reported'; Files = @{}; Dependency = ''; Expected = '\[Warning\] The PSF fixups need msvcp140\.dll, vcruntime140\.dll, and the package does not hold them' }
        @{ Name = 'the runtime of another architecture does not count';   Files = @{ 'App\msvcp140.dll' = 'x86'; 'App\vcruntime140.dll' = 'x86' }; Dependency = ''; Expected = '\[Warning\] The PSF fixups need msvcp140\.dll, vcruntime140\.dll' }
        @{ Name = 'a runtime in the package is enough';                   Files = @{ 'App\msvcp140.dll' = 'x64'; 'VFS\SystemX64\VCRUNTIME140.dll' = 'x64' }; Dependency = ''; Expected = $null }
        @{ Name = 'Microsoft''s framework package is enough';             Files = @{}; Dependency = 'Microsoft.VCLibs.140.00.UWPDesktop'; Expected = $null }
        @{ Name = 'a fixup that needs no runtime is fine';                Fixup = 'TraceFixup64.dll'; Imports = 'KERNEL32.dll'; Files = @{}; Dependency = ''; Expected = $null }
        @{ Name = 'a debug build of PSF is reported as such';             Imports = 'VCRUNTIME140D.dll', 'MSVCP140.dll'; Files = @{}; Dependency = ''; Expected = '\[Warning\] These PSF files are a debug build' }
    ) {
        $root = Join-Path -Path $TestDrive -ChildPath ([guid]::NewGuid().ToString('N'))
        $fixup = if ($Fixup) { $Fixup } else { 'FileRedirectionFixup64.dll' }
        $imports = if ($Imports) { $Imports } else { 'KERNEL32.dll', 'MSVCP140.dll', 'VCRUNTIME140.dll' }
        Add-TestFile -Root $root -Path "App\$fixup" -Bytes (New-TestPe -Imports $imports)
        Add-TestFile -Root $root -Path 'App\PsfLauncher64.exe' -Bytes (New-TestPe -Imports 'VCRUNTIME140.dll')
        foreach ($path in $Files.Keys) { Add-TestFile -Root $root -Path $path -Bytes (New-TestPe -Machine $Files[$path]) }
        [xml]$manifest = '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Dependencies><PackageDependency Name="{0}" /></Dependencies></Package>' -f $Dependency
        $log = & (Get-Module MSIX) { param($w, $f, $m) _MsixTestPsfRuntime -Workspace $w -PsfFile $f -Manifest $m } $root @("App\$fixup", 'App\PsfLauncher64.exe') $manifest 6>&1 | Out-String -Width 4096
        if ($Expected) { $log | Should -Match $Expected } else { $log | Should -BeNullOrEmpty }
    }
}

Describe 'Add-MsixVcRuntimeBundle on a real package' -Tag 'VcRuntime', 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-vcrt-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue } }

    It 'bundles concrt140.dll past 8 MB and the release CRT, and warns about the debug CRT' {
        $app = 'VFS\ProgramFilesX64\App'
        $fx  = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'vc-base.msix') -Executable "$app\app.exe" -Files @(
            @{ Path = "$app\app.exe";            Bytes = (New-TestPe -Imports 'KERNEL32.dll', 'VCRUNTIME140.dll') }
            @{ Path = "$app\server.dll";         Bytes = (New-TestPe -Imports 'CONCRT140.dll', 'MSVCP140.dll' -Padding 9MB) }
            @{ Path = "$app\beam.debug.smp.dll"; Bytes = (New-TestPe -Imports 'ucrtbased.dll', 'VCRUNTIME140D.dll') }
        )
        $src = New-TestRedist -Root (Join-Path $script:Dir 'redist') -Dlls @{ x64 = 'vcruntime140.dll', 'msvcp140.dll', 'concrt140.dll' }
        $out = Join-Path $script:Dir 'vc.msix'

        $r = Add-MsixVcRuntimeBundle -PackagePath $fx.PackagePath -SourceFolder $src -OutputPath $out -SkipSigning

        $r.Bundled | Should -Be @('concrt140.dll', 'msvcp140.dll', 'vcruntime140.dll')
        ($r.Warnings -join "`n") | Should -Match 'Debug VC\+\+ runtime not bundled: ucrtbased\.dll, vcruntime140d\.dll'
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($out)
        try { $entries = @($zip.Entries | ForEach-Object { [Uri]::UnescapeDataString($_.FullName) }) } finally { $zip.Dispose() }
        foreach ($n in 'concrt140.dll', 'msvcp140.dll', 'vcruntime140.dll') {
            $entries | Should -Contain "VFS/ProgramFilesX64/App/$n"
        }
        @($entries | Where-Object { $_ -match '(?i)(ucrtbased|vcruntime140d)\.dll$' }).Count | Should -Be 0
    }

    It 'gives a package at -OutputPath when nothing is missing as well' {
        $fx  = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'vc0-base.msix') -Files @{ Path = 'VFS\ProgramFilesX64\App\app.exe'; Bytes = (New-TestPe -Imports 'KERNEL32.dll') }
        $out = Join-Path $script:Dir 'vc0.msix'
        Add-MsixVcRuntimeBundle -PackagePath $fx.PackagePath -SourceFolder $script:Dir -OutputPath $out -SkipSigning 6>$null | Should -BeNullOrEmpty
        (Get-FileHash -LiteralPath $out).Hash | Should -Be (Get-FileHash -LiteralPath $fx.PackagePath).Hash
    }

    It 'bundles MFC with its runtime chain and a helper program''s own copy; a re-scan finds nothing missing' {
        $bin = 'VFS\ProgramFilesX64\Tool\bin'
        $fx  = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'vc2-base.msix') -Executable "$bin\tool.exe" -Files @(
            @{ Path = "$bin\tool.exe";            Bytes = (New-TestPe -Imports 'MFC140U.dll', 'MSVCP140_ATOMIC_WAIT.dll', 'MSVCP140.dll', 'VCRUNTIME140.dll') }
            @{ Path = "$bin\helpers\askpass.exe"; Bytes = (New-TestPe -Imports 'VCRUNTIME140.dll') }
        )
        $src = New-TestRedist -Root (Join-Path $script:Dir 'redist2') -Dlls @{
            x64 = 'mfc140u.dll', 'msvcp140.dll', 'msvcp140_atomic_wait.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'
        } -Imports $script:RealRedistImports
        $out = Join-Path $script:Dir 'vc2.msix'

        $r = Add-MsixVcRuntimeBundle -PackagePath $fx.PackagePath -SourceFolder $src -OutputPath $out -SkipSigning

        $r.Warnings | Should -BeNullOrEmpty
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $zip = [IO.Compression.ZipFile]::OpenRead($out)
        try { $entries = @($zip.Entries | ForEach-Object { [Uri]::UnescapeDataString($_.FullName) }) } finally { $zip.Dispose() }
        # tool.exe imports no vcruntime140_1.dll itself: x64 mfc140u.dll and msvcp140.dll do.
        foreach ($n in 'mfc140u.dll', 'msvcp140.dll', 'msvcp140_atomic_wait.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') {
            $entries | Should -Contain "VFS/ProgramFilesX64/Tool/bin/$n"
        }
        $entries | Should -Contain 'VFS/ProgramFilesX64/Tool/bin/helpers/vcruntime140.dll'
        $entries | Should -Not -Contain 'VFS/ProgramFilesX64/Tool/bin/helpers/mfc140u.dll'

        (Get-MsixVcRuntimeReference -PackagePath $out).Missing | Should -BeNullOrEmpty
    }
}
