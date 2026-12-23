# Where Add-MsixPsfV2 puts PSF, for which programs, and what config.json says.

BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixPsfTestPackage.ps1')
}

AfterAll { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Add-MsixPsfV2 on packages with several applications' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'gives every application its own launcher and config entry' {
        $p = New-TestPackage -Name 'two' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'B'; Exe = 'App\b.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        $r.Exe['A'] | Should -Be 'App\PsfLauncher64.exe'
        $r.Exe['B'] | Should -Be 'App\PsfLauncher64_2.exe'
        $r.Files    | Should -Contain 'App\PsfLauncher64_2.exe'
        $r.ConfigPath | Should -Be 'App\config.json'
        @($r.Config.applications | ForEach-Object { "$($_.id)=$($_.executable)" }) | Should -Be 'A=App/a.exe', 'B=App/b.exe'
        @($r.Config.processes | ForEach-Object { "$($_.executable):$($_.fixups[0].dll)" }) |
            Should -Be 'a:App\FileRedirectionFixup.dll', 'b:App\FileRedirectionFixup.dll'
    }

    It 'writes the path of every fixup DLL in the package, also of one that was there already' {
        # With only a name PSF searches the package, while FileRedirectionFixup is active already.
        # With the manifest setting for writes in the app's own folder and files in VFS\Common AppData,
        # the app then did not start.
        $folder = 'VFS\ProgramFilesX64\My App'
        $p = New-TestPackage -Name 'dllpath' -App @{ Id = 'A'; Exe = "$folder\PsfLauncher64.exe" } -File @(
            @{ Path = "$folder\a.exe"; Bytes = (New-TestExe) }
            @{ Path = "$folder\config.json"; Content = '{"applications":[{"id":"A","executable":"VFS/ProgramFilesX64/My App/a.exe"}],"processes":[{"executable":"a","fixups":[{"dll":"TraceFixup.dll"},{"dll":"ContosoFixup.dll"}]}]}' })
        Add-TestPsf -Path $p -Fixups (& $script:Redirect), (New-MsixPsfRegLegacyConfig -Hive HKLM -Access Full2MaxAllowed -Patterns 'SOFTWARE\*') 6>$null
        $r = Read-TestPackage -Path $p
        # The module does not have the DLL of Contoso, so it does not know where that one is.
        $r.Config.processes[0].fixups.dll | Should -Be "$folder\TraceFixup.dll", 'ContosoFixup.dll', "$folder\FileRedirectionFixup.dll", "$folder\RegLegacyFixups.dll"
        foreach ($name in 'TraceFixup', 'FileRedirectionFixup', 'RegLegacyFixups') { $r.Files | Should -Contain "$folder\${name}64.dll" }
    }

    It 'corrects a package that has only the names, without a new fixup' {
        $p = New-TestPackage -Name 'dllname' -App @{ Id = 'A'; Exe = 'App\PsfLauncher64.exe' } -File @(
            @{ Path = 'App\a.exe'; Bytes = (New-TestExe) }
            @{ Path = 'App\config.json'; Content = '{"applications":[{"id":"A","executable":"App/a.exe"}],"processes":[{"executable":"a","fixups":[{"dll":"FileRedirectionFixup.dll"},{"dll":"RegLegacyFixups.dll"}]}]}' })
        Add-TestPsf -Path $p -Fixups @()
        (Read-TestPackage -Path $p).Config.processes[0].fixups.dll | Should -Be 'App\FileRedirectionFixup.dll', 'App\RegLegacyFixups.dll'
    }

    It 'puts the PSF files in the package root when the programs are in different folders' {
        # PSF reads the config.json at the root, or the one next to the running
        # program. A program in the other folder would find neither.
        $p = New-TestPackage -Name 'folders' -App @{ Id = 'A'; Exe = 'One\a.exe' }, @{ Id = 'B'; Exe = 'Two\b.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        @($r.Exe.Values)  | Should -Be 'PsfLauncher64.exe', 'PsfLauncher64_2.exe'
        $r.ConfigPath     | Should -Be 'config.json'
        foreach ($file in 'PsfRuntime64.dll', 'PsfRunDll64.exe', 'FileRedirectionFixup64.dll') { $r.Files | Should -Contain $file }
    }

    It 'moves an existing config to the root when it wraps a program in another folder' {
        # What older module versions left: only the first Application has PSF.
        $config = '{"applications":[{"id":"A","executable":"One/a.exe","arguments":"/keep"}],"processes":[{"executable":"a","fixups":[{"dll":"One\\TraceFixup.dll","config":{"traceMethod":"eventlog"}}]}]}'
        $p = New-TestPackage -Name 'extend' -App @{ Id = 'A'; Exe = 'One\PsfLauncher64.exe' }, @{ Id = 'B'; Exe = 'Two\b.exe' } -File @(
            @{ Path = 'One\a.exe'; Bytes = (New-TestExe) }, @{ Path = 'One\config.json'; Content = $config }, @{ Path = 'One\PsfRuntime64.dll'; Content = 'old' })
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        $r.Exe['A']   | Should -Be 'One\PsfLauncher64.exe'
        $r.Exe['B']   | Should -Be 'PsfLauncher64.exe'
        $r.ConfigPath | Should -Be 'config.json'
        $r.Files      | Should -Not -Contain 'One\config.json'
        $r.Config.applications[0].arguments | Should -Be '/keep'
        @($r.Config.processes[0].fixups.dll) | Should -Be 'TraceFixup.dll', 'FileRedirectionFixup.dll'
        @($r.Config.processes[1].fixups.dll) | Should -Be 'FileRedirectionFixup.dll'
    }

    It 'leaves a Chromium-based application out and wraps the others' {
        $p = New-TestPackage -Name 'mixed' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'Web'; Exe = 'Web\web.exe' } `
                             -File @{ Path = 'Web\chrome_elf.dll'; Content = 'x' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        $r.Exe['A']   | Should -Be 'App\PsfLauncher64.exe'
        $r.Exe['Web'] | Should -Be 'Web\web.exe'
        @($r.Config.applications.id) | Should -Be 'A'
    }
}

Describe 'Add-MsixPsfV2 bitness' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'follows the program: <Case>' -TestCases @(
        @{ Case = 'a 64-bit exe outside an x64 folder'; Exe = 'App\app.exe'; Machine = 'x64'; Flags = 0; Architecture = 'x64'; Bits = '64' }
        @{ Case = 'a 32-bit exe in an x64 package and folder'; Exe = 'VFS\ProgramFilesX64\App\app.exe'; Machine = 'x86'; Flags = 0; Architecture = 'x64'; Bits = '32' }
        @{ Case = 'a .NET AnyCPU exe runs as 64-bit'; Exe = 'App\app.exe'; Machine = 'x86'; Flags = 1; Architecture = 'x64'; Bits = '64' }
        @{ Case = 'a .NET exe that prefers 32-bit'; Exe = 'App\app.exe'; Machine = 'x86'; Flags = 0x20003; Architecture = 'x64'; Bits = '32' }
    ) {
        $p = New-TestPackage -Name "bits-$Machine-$Flags" -Architecture $Architecture -App @{ Id = 'A'; Exe = $Exe; Bytes = (New-TestExe -Machine $Machine -ClrFlags $Flags) }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        $folder = $Exe -replace '[^\\]*$', ''
        $r.Exe['A'] | Should -Be "${folder}PsfLauncher$Bits.exe"
        foreach ($file in "$($folder)PsfRuntime$Bits.dll", "PsfRunDll$Bits.exe", "$($folder)FileRedirectionFixup$Bits.dll") { $r.Files | Should -Contain $file }
        @($r.Files | Where-Object { $_ -match 'Psf|Fixup' }).Count | Should -Be 4
    }

    It 'lets a rule for C:\Program Files work in a program of either kind: <Machine>' -ForEach @(
        # In a 32-bit program PSF takes that folder for one on the drive (measured).
        @{ Machine = 'x64'; Extra = @() }
        @{ Machine = 'x86'; Extra = 'VFS/AppVPackageDrive/Program Files/App/ .*\.log', 'VFS/AppVPackageDrive/Program Files/Common Files/App .*\.ini' }
    ) {
        $p = New-TestPackage -Name "folder-$Machine" -App @{ Id = 'A'; Exe = 'App\a.exe'; Bytes = (New-TestExe -Machine $Machine) }
        $rules = (& $script:Redirect 'VFS/ProgramFilesX64/App/' '.*\.log'), (& $script:Redirect 'VFS/ProgramFilesCommonX64/App' '.*\.ini'), (& $script:Redirect 'App/' '.*\.txt')
        foreach ($run in 1, 2) { Add-TestPsf -Path $p -Fixups $rules }
        @((Read-TestPackage -Path $p).Config.processes[0].fixups[0].config.redirectedPaths.packageRelative | ForEach-Object { "$($_.base) $($_.patterns)" }) |
            Should -Be (@('VFS/ProgramFilesX64/App/ .*\.log', 'VFS/ProgramFilesCommonX64/App .*\.ini', 'App/ .*\.txt') + $Extra)
    }

    It 'falls back to the package architecture for an exe it cannot read' {
        $p = New-TestPackage -Name 'bits-stub' -App @{ Id = 'A'; Exe = 'App\app.exe'; Bytes = [byte[]](0x4D, 0x5A) }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        (Read-TestPackage -Path $p).Exe['A'] | Should -Be 'App\PsfLauncher64.exe'
    }

    It 'adds both builds for a 32-bit and a 64-bit program' {
        $p = New-TestPackage -Name 'bits-both' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'B'; Exe = 'App\b.exe'; Bytes = (New-TestExe -Machine 'x86') }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        @($r.Exe.Values) | Should -Be 'App\PsfLauncher64.exe', 'App\PsfLauncher32.exe'
        foreach ($bits in 32, 64) { foreach ($file in "PsfRuntime$bits.dll", "FileRedirectionFixup$bits.dll") { $r.Files | Should -Contain "App\$file" } }
    }

    It 'puts PsfRunDll in the package root, where a program finds it that starts one of the other architecture' {
        # PSF looks in the root. A copy in another folder it starts by its name
        # alone, so the other program did not start: error 2, file not found.
        $p = New-TestPackage -Name 'bits-start' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'B'; Exe = 'App\b.exe'; Bytes = (New-TestExe -Machine 'x86') } -File @(
            @{ Path = 'App\PsfRunDll64.exe'; Content = 'from an older module version' })
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        @((Read-TestPackage -Path $p).Files | Where-Object { $_ -match 'RunDll' } | Sort-Object) | Should -Be 'PsfRunDll32.exe', 'PsfRunDll64.exe'
    }
}

Describe 'Add-MsixPsfV2 with a fixup for another program of the app' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'adds the PSF files that a 32-bit helper of a 64-bit app needs' {
        $p = New-TestPackage -Name 'helper' -App @{ Id = 'A'; Exe = 'App\a.exe' } -File @{ Path = 'Tools\helper.exe'; Bytes = (New-TestExe -Machine x86) }
        $redirect = & $script:Redirect
        $redirect['process'] = 'helper'
        Add-TestPsf -Path $p -Fixups $redirect
        $r = Read-TestPackage -Path $p
        $r.Files | Should -Contain 'App\FileRedirectionFixup32.dll'
        $r.Files | Should -Contain 'App\PsfRuntime32.dll'
        $r.Files | Should -Contain 'PsfRunDll32.exe'
        $r.Config.processes.executable        | Should -Be 'a', 'helper'
        @($r.Config.processes[0].fixups).Count | Should -Be 0
        $r.Config.processes[1].fixups.dll      | Should -Be 'App\FileRedirectionFixup.dll'
    }

    It 'lets a rule for C:\Program Files work in such a helper' {
        # The app is 64-bit, but the rule is for a program that is not.
        $p = New-TestPackage -Name 'helperfolder' -App @{ Id = 'A'; Exe = 'App\a.exe' } -File @{ Path = 'Tools\helper.exe'; Bytes = (New-TestExe -Machine x86) }
        $redirect = & $script:Redirect 'VFS/ProgramFilesX64/App/' '.*\.log'
        $redirect['process'] = 'helper'
        Add-TestPsf -Path $p -Fixups $redirect
        (Read-TestPackage -Path $p).Config.processes[1].fixups[0].config.redirectedPaths.packageRelative.base |
            Should -Be 'VFS/ProgramFilesX64/App/', 'VFS/AppVPackageDrive/Program Files/App/'
    }

    It 'says so when no program in the package has that name' {
        $p = New-TestPackage -Name 'nohelper' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        $redirect = & $script:Redirect
        $redirect['process'] = 'helper'
        Add-TestPsf -Path $p -Fixups $redirect 6>&1 | Out-String -Width 4096 | Should -Match "\[Warning\] No program in the package has a name that matches 'helper'"
    }
}

Describe 'Add-MsixPsfV2 config.json that PSF can use' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'writes one entry for several fixups with the same DLL' {
        # PSF takes the first fixups[] entry of a DLL and ignores the rest.
        $p = New-TestPackage -Name 'samedll' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect 'one' '.*\.a'), (& $script:Redirect 'two' '.*\.b')
        $fixups = @((Read-TestPackage -Path $p).Config.processes[0].fixups)
        $fixups.Count | Should -Be 1
        @($fixups[0].config.redirectedPaths.packageRelative.base) | Should -Be 'one', 'two'
    }

    It 'escapes a program name that is not a valid pattern' {
        $p = New-TestPackage -Name 'plus' -App @{ Id = 'A'; Exe = 'App\notepad++.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $pattern = (Read-TestPackage -Path $p).Config.processes[0].executable
        'notepad++' -cmatch "^(?:$pattern)$" | Should -BeTrue
    }

    It 'replaces the fixup file without 32 or 64 that older versions wrote' {
        # PSF takes a file with exactly the name in config.json first.
        $p = New-TestPackage -Name 'oldname' -App @{ Id = 'A'; Exe = 'App\PsfLauncher64.exe' } -File @(
            @{ Path = 'App\a.exe'; Bytes = (New-TestExe) }, @{ Path = 'App\FileRedirectionFixup.dll'; Content = 'old' },
            @{ Path = 'App\config.json'; Content = '{"applications":[{"id":"A","executable":"App/a.exe"}],"processes":[{"executable":"a","fixups":[{"dll":"FileRedirectionFixup.dll"}]}]}' })
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        @((Read-TestPackage -Path $p).Files | Where-Object { $_ -match 'FileRedirection' }) | Should -Be 'App\FileRedirectionFixup64.dll'
    }

    It 'gives a package a VFS folder when a rule needs it, and takes it away again: <Name>' -ForEach @(
        # Without that folder PSF redirects nothing outside the package (measured).
        @{ Name = 'none';     Files = @();                                                          Base = 'VFS/Common AppData/App/'; Expected = 'VFS\psf.txt' }
        @{ Name = 'has one';  Files = @(@{ Path = 'VFS\Common AppData\App\x.ini'; Content = 'x' }); Base = 'VFS/Common AppData/App/'; Expected = 'VFS\Common AppData\App\x.ini' }
        @{ Name = 'own';      Files = @();                                                          Base = 'App/';                    Expected = $null }
    ) {
        $p = New-TestPackage -Name "vfs-$Name" -App @{ Id = 'A'; Exe = 'App\a.exe' } -File $Files
        $before = (Read-TestPackage -Path $p).Files
        Add-TestPsf -Path $p -Fixups (& $script:Redirect $Base)
        Add-TestPsf -Path $p -Fixups (& $script:Redirect $Base '.*\.ini')
        @((Read-TestPackage -Path $p).Files | Where-Object { $_ -like 'VFS\*' }) | Should -Be $Expected
        Remove-MsixPsf -PackagePath $p -SkipSigning
        (Read-TestPackage -Path $p).Files | Should -Be $before
    }

    It 'keeps away from a config.json of the app' {
        $p = New-TestPackage -Name 'ownconfig' -App @{ Id = 'A'; Exe = 'App\a.exe' } -File @{ Path = 'App\config.json'; Content = '{"theme":"dark"}' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        $r = Read-TestPackage -Path $p
        $r.Text['App\config.json'] | Should -Be '{"theme":"dark"}'
        $r.ConfigPath | Should -Be 'config.json'
        $r.Exe['A']   | Should -Be 'PsfLauncher64.exe'
    }

    It 'stops when the app has its own config.json in the package root' {
        $p = New-TestPackage -Name 'rootconfig' -App @{ Id = 'A'; Exe = 'App\a.exe' } -File @{ Path = 'config.json'; Content = '{"theme":"dark"}' }
        $hash = (Get-FileHash -LiteralPath $p).Hash
        { Add-TestPsf -Path $p -Fixups (& $script:Redirect) } | Should -Throw '*its own config.json*'
        (Get-FileHash -LiteralPath $p).Hash | Should -Be $hash
    }

    It 'writes a start script path the launcher finds: <Case>' -TestCases @(
        @{ Case = 'file name, program in a folder'; Script = 'setup.ps1'; Work = $null; Expected = 'App\setup.ps1' }
        @{ Case = 'file name with a working directory'; Script = 'setup.ps1'; Work = 'App'; Expected = 'setup.ps1' }
        @{ Case = 'file name with another working directory'; Script = 'setup.ps1'; Work = 'Data'; Expected = '%MsixPackageRoot%\App\setup.ps1' }
        @{ Case = 'path from the package root'; Script = 'App\setup.ps1'; Work = $null; Expected = 'App\setup.ps1' }
        @{ Case = 'a PSF variable is left alone'; Script = '%MsixPackageRoot%\App\setup.ps1'; Work = $null; Expected = '%MsixPackageRoot%\App\setup.ps1' }
    ) {
        $file = Join-Path -Path $script:Dir -ChildPath 'setup.ps1'
        Set-Content -LiteralPath $file -Value 'exit 0'
        $p = New-TestPackage -Name 'script' -App @{ Id = 'A'; Exe = 'App\a.exe' } -File @{ Path = 'Data\x.txt'; Content = 'x' }
        $with = @{ AppOptions = (New-MsixPsfStartScriptConfig -AppId 'A' -ScriptPath $Script); AdditionalFiles = $file }
        if ($Work) { $with['WorkingDirectory'] = $Work }
        Add-TestPsf -Path $p -With $with
        (Read-TestPackage -Path $p).Config.applications[0].startScript.scriptPath | Should -Be $Expected
    }
}
