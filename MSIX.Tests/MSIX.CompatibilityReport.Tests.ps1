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
            $script:Own = 'C:\Program Files\WindowsApps\MSIX.IntegrationTest_1.0.0.0_x64__abcdefghjkmnp'
            Set-Content -LiteralPath $script:Log -Encoding UTF8 -Value @(
                "[00:00:01.234 8472:A1B] CreateFileW: $script:Own\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED"
                "[00:00:01.300 8472:A1B] CreateFileW: $script:Own\VFS\ProgramFilesX64\App\other.txt -> ACCESS_DENIED"
                '[00:00:01.400 8472:A1B] RegCreateKeyExW: HKLM\SOFTWARE\App -> ACCESS_DENIED'
            )
        }
    }
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'a denied write in the package folder: the setting that allows it, and PSF for that folder' {
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -TraceLogPath $script:Log 6>$null
        @($r.Findings | Where-Object Category -eq 'FileRedirectionFixup').Count | Should -Be 2 -Because 'the trace holds two denied files'
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixInstalledLocationVirtualization') -Because 'no manifest setting makes HKLM writable'
        @($r.SuggestedFixups).dll           | Should -Be @('FileRedirectionFixup.dll', 'RegLegacyFixups.dll')
        $r.SuggestedFixups[0].config.redirectedPaths.packageRelative[0].base     | Should -Be 'VFS/ProgramFilesX64/App/'
        $r.SuggestedFixups[0].config.redirectedPaths.packageRelative[0].patterns | Should -Be @('.*')
    }

    It 'suggests nothing for that folder when the manifest has the setting' {
        $done = Join-Path $script:Work 'own-folder.msix'
        Set-MsixInstalledLocationVirtualization -PackagePath $script:App -OutputPath $done -SkipSigning -Confirm:$false 6>$null
        $r = Get-MsixCompatibilityReport -PackagePath $done -TraceLogPath $script:Log 6>$null
        @($r.SuggestedManifestFixes) | Should -BeNullOrEmpty
        @($r.SuggestedFixups).dll    | Should -Be @('RegLegacyFixups.dll') -Because 'the trace is from before the setting'
    }

    It 'still suggests it when the manifest only has the AppData setting' {
        $appData = Join-Path $script:Work 'appdata.msix'
        Set-MsixFileSystemWriteVirtualization -PackagePath $script:App -OutputPath $appData -SkipSigning -Confirm:$false 6>$null
        $r = Get-MsixCompatibilityReport -PackagePath $appData -TraceLogPath $script:Log 6>$null
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixInstalledLocationVirtualization')
    }

    It 'suggests it when the write is denied, not when the app only looks for a file' {
        $log  = Join-Path $script:Work 'look.log'
        $rows = 'NAME_NOT_FOUND', 'ACCESS_DENIED' | ForEach-Object { "[00:00:01.234 8472:A1B] CreateFileW: $script:Own\App\settings.ini -> $_" }
        Set-Content -LiteralPath $log -Encoding UTF8 -Value $rows[0]
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -TraceLogPath $log 6>$null
        @($r.SuggestedManifestFixes) | Should -BeNullOrEmpty
        @($r.SuggestedFixups)        | Should -BeNullOrEmpty

        Set-Content -LiteralPath $log -Encoding UTF8 -Value $rows
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -TraceLogPath $log 6>$null
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixInstalledLocationVirtualization')
        $r.SuggestedFixups[0].config.redirectedPaths.packageRelative[0].base | Should -Be 'App/'
    }

    It 'suggests nothing for a registry key that the app only looks for' {
        $log = Join-Path $script:Work 'key.log'
        Set-Content -LiteralPath $log -Encoding UTF8 -Value '[00:00:01.234 8472:A1B] RegOpenKeyExW: HKLM\SOFTWARE\Foo -> NAME_NOT_FOUND'
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -TraceLogPath $log 6>$null
        @($r.Findings).Category | Should -Not -Contain 'RegLegacyFixups'
        @($r.SuggestedFixups)   | Should -BeNullOrEmpty
    }

    It 'a failed write outside the package (<Path>, <Result>): PSF for that folder, also in the printed commands' -ForEach @(
        @{ Path = 'C:\Program Files\App\log.txt';   Result = 'ACCESS_DENIED';  Folder = 'C:\Program Files\App';   Base = 'VFS/ProgramFilesX64/App/' }
        @{ Path = 'C:\Program Files\App\log.txt';   Result = 'PATH_NOT_FOUND'; Folder = 'C:\Program Files\App';   Base = 'VFS/ProgramFilesX64/App/' }
        @{ Path = 'C:\ProgramData\Tom''s\log.txt';  Result = 'ACCESS_DENIED';  Folder = 'C:\ProgramData\Tom''s';  Base = 'VFS/Common AppData/Tom''s/' }
    ) {
        $log = Join-Path $script:Work 'outside.log'
        Set-Content -LiteralPath $log -Encoding UTF8 -Value "[00:00:01.234 8472:A1B] CreateFileW: $Path -> $Result"
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -TraceLogPath $log 6>$null
        $f = @($r.Findings | Where-Object Category -eq 'FileRedirectionFixup')
        $f.Count                        | Should -Be 1
        $f[0].Recommendation            | Should -Match ([regex]::Escape($Folder))
        @($r.SuggestedManifestFixes)    | Should -BeNullOrEmpty -Because 'no manifest setting helps there'
        @($r.SuggestedFixups).Count     | Should -Be 1
        $r.SuggestedFixups[0].config.redirectedPaths.packageRelative[0].base     | Should -Be $Base
        $r.SuggestedFixups[0].config.redirectedPaths.packageRelative[0].patterns | Should -Be @('.*')
        $r.RecommendedCommands -join "`n" | Should -Match ([regex]::Escape("-Base '$($Base.Replace("'", "''"))' -Patterns"))
    }

    It 'reads the log that PSF writes' {
        # A piece of a real log: see MSIX.Trace.Tests.ps1. The name of the folder in the package shows
        # that C:\ProgramData\TProbe.T64 is one of this app.
        $app = (New-MsixTestFixture -OutputPath (Join-Path $script:Work 'psf-log.msix') -Files @(
            @{ Path = 'VFS\ProgramFilesX64\TProbe.T64\shipped.txt'; Content = 'x' })).PackagePath
        $r = Get-MsixCompatibilityReport -PackagePath $app -TraceLogPath (Join-Path $PSScriptRoot 'TraceFixup-DebugView.log') 6>$null
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixInstalledLocationVirtualization')
        @($r.SuggestedFixups | Where-Object dll -eq 'FileRedirectionFixup.dll' | ForEach-Object { $_.config.redirectedPaths.packageRelative[0].base }) |
            # The last one is of the program that ran at the same time. Its log does not say why the write failed.
            Should -Be @('VFS/ProgramFilesX64/TProbe.T64/', 'VFS/Common AppData/TProbe.T64/', 'VFS/ProgramFilesX64/TMade.T64/', 'VFS/ProgramFilesX86/TProbe.T32/')
        @($r.SuggestedFixups | Where-Object dll -eq 'RegLegacyFixups.dll').Count | Should -Be 1
        @($r.Findings).Category | Should -Contain 'WorkingDirectory'
    }

    It 'a path that is not there: only a failed write in a folder with a name from the package' {
        # The installer made C:\ProgramData\My App without files, and a package
        # cannot hold an empty folder. It does hold the folder of the program.
        $app = (New-MsixTestFixture -OutputPath (Join-Path $script:Work 'folders.msix') -Files @(
            @{ Path = 'VFS\ProgramFilesX86\My App\data\text.xml'; Content = 'x' })).PackagePath
        $log = Join-Path $script:Work 'folders.log'
        # The same file name in both: the first must not hide the second.
        Set-Content -LiteralPath $log -Encoding UTF8 -Value @(
            '[00:00:01.234 8472:A1B] CreateFileW: C:\ProgramData\Other\app.log -> PATH_NOT_FOUND'
            '[00:00:01.234 8472:A1B] CreateFileW: C:\ProgramData\My App\app.log -> PATH_NOT_FOUND')
        $all = Get-MsixCompatibilityReport -PackagePath $app -TraceLogPath $log 6>&1
        $r, $said = $all.Where({ $_ -isnot [Management.Automation.InformationRecord] }, 'Split')
        $said -join "`n" | Should -Match 'belong to the app: C:\\ProgramData\\Other\.' -Because 'the report must not leave out a folder in silence'
        @($r.Findings | Where-Object Category -eq 'FileRedirectionFixup').Symptom | Should -Be @("CreateFileW on 'C:\ProgramData\My App\app.log' returned PATH_NOT_FOUND")
        @($r.SuggestedFixups | ForEach-Object { $_.config.redirectedPaths.packageRelative[0].base }) | Should -Be @('VFS/Common AppData/My App/')
    }

    It 'a path that is not there: also in a folder with the name of the app or its publisher' {
        # The MSIX Packaging Tool puts the files in the root of the package when it
        # knows the install location. No folder in the package has the name then.
        $app = (New-MsixTestFixture -OutputPath (Join-Path $script:Work 'root.msix') -Name 'Suite-12.1').PackagePath
        $log = Join-Path $script:Work 'root.log'
        Set-Content -LiteralPath $log -Encoding UTF8 -Value @(foreach ($folder in 'Program Files\Suite', 'ProgramData\Integration Test', 'Program Files\Java', 'Program Files\Su') {
            "[00:00:01.234 8472:A1B] CreateFileW: C:\$folder\app.log -> PATH_NOT_FOUND" })
        $r = Get-MsixCompatibilityReport -PackagePath $app -TraceLogPath $log 6>$null
        @($r.SuggestedFixups | ForEach-Object { $_.config.redirectedPaths.packageRelative[0].base }) | Should -Be @('VFS/ProgramFilesX64/Suite/', 'VFS/Common AppData/Integration Test/')
    }

    It 'a Process Monitor capture gives the same' {
        Mock -ModuleName MSIX Get-MsixProcMonFailure {
            $write  = 'Desired Access: Generic Write, Read Attributes, Disposition: OverwriteIf, Options: Synchronous IO Non-Alert, Non-Directory File'
            $folder = 'Desired Access: Read Data/List Directory, Synchronize, Disposition: Create, Options: Directory, Synchronous IO Non-Alert'
            $look   = 'Desired Access: Generic Read, Disposition: Open, Options: Synchronous IO Non-Alert, Non-Directory File, Attributes: n/a, ShareMode: Read, Write'
            $list   = 'Desired Access: Read Data/List Directory, Synchronize, Disposition: Open, Options: Directory, Synchronous IO Non-Alert'
            $change = 'Desired Access: Generic Read/Write, Disposition: Open, Options: Synchronous IO Non-Alert, Non-Directory File'
            foreach ($row in @('C:\ProgramData\App\log.txt', 'ACCESS DENIED', $write), @('C:\ProgramData\App\new.txt', 'ACCESS DENIED', $write),
                             @('C:\Program Files\App\log.txt', 'PATH NOT FOUND', $write), @('C:\Program Files\Made', 'ACCESS DENIED', $folder),
                             # A file of the package that the app changes.
                             @('C:\Program Files\Common Files\App\data.mdb', 'PATH NOT FOUND', $change),
                             # No problem that PSF solves: reads, a folder of another program, no folder, the app's own folder.
                             @('C:\Program Files (x86)\App\x.ini', 'PATH NOT FOUND', $look), @('C:\ProgramData\Vendor\x.ini', 'ACCESS DENIED', $look), @('C:\ProgramData\Application Data', 'ACCESS DENIED', $list),
                             @('C:\Program Files\Vendor\x.ini', 'ACCESS DENIED', $look),
                             @('C:\ProgramData\Other\x.ini', 'PATH NOT FOUND', $write), @('C:\ProgramData\x.ini', 'ACCESS DENIED', $write), @("$script:Own\VFS\x\y.ini", 'PATH NOT FOUND', $write)) {
                [pscustomobject]@{ 'Process Name' = 'app.exe'; Operation = 'CreateFile'; Path = $row[0]; Result = $row[1]; Detail = $row[2] }
            }
            # A capture has the rows of every program on the PC.
            foreach ($folder in 'ProgramData', 'Program Files') {
                [pscustomobject]@{ 'Process Name' = 'updater.exe'; Operation = 'CreateFile'; Path = "C:\$folder\Updater\x.log"; Result = 'ACCESS DENIED'; Detail = $write }
            }
        }
        $expected = 'VFS/Common AppData/App/', 'VFS/ProgramFilesX64/App/', 'VFS/ProgramFilesX64/Made/', 'VFS/ProgramFilesCommonX64/App/'
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -PmlPath 'C:\nope.pml' 6>$null
        @($r.Findings | Where-Object Category -eq 'FileRedirectionFixup').Count | Should -Be 5
        @($r.SuggestedFixups | ForEach-Object { $_.config.redirectedPaths.packageRelative[0].base }) | Should -Be $expected
        $r = Get-MsixCompatibilityReport -PackagePath $script:App -PmlPath 'C:\nope.pml' -ProcessName 'updater' 6>$null
        @($r.SuggestedFixups | ForEach-Object { $_.config.redirectedPaths.packageRelative[0].base }) | Should -Be ($expected + 'VFS/Common AppData/Updater/' + 'VFS/ProgramFilesX64/Updater/') -Because 'the caller chose the program'
    }

    It 'files that look writable: the finding names the setting and the PSF folder (<Exe>)' -ForEach @(
        @{ Exe = 'VFS\ProgramFilesX64\App\app.exe'; Log = 'VFS\ProgramFilesX64\App\app.log'; Base = 'VFS/ProgramFilesX64/App/' }
        @{ Exe = 'app.exe';                          Log = 'app.log';                          Base = '' }
    ) {
        $package = (New-MsixTestFixture -OutputPath (Join-Path $script:Work "writable-$($Base.Length).msix") -Executable $Exe -Files @(@{ Path = $Log; Content = 'x' })).PackagePath
        $r = Get-MsixCompatibilityReport -PackagePath $package 6>$null
        $f = @($r.Findings | Where-Object Category -eq 'ManifestFix:InstalledLocationVirtualization')
        $f.Count             | Should -Be 1
        $f[0].Evidence       | Should -Be 'app.log'
        $f[0].Recommendation | Should -Match ([regex]::Escape("Set-MsixInstalledLocationVirtualization -PackagePath '$package'"))
        $f[0].Recommendation | Should -Match ([regex]::Escape("older builds: Apply FileRedirectionFixup -Base '$Base' -Patterns '.*'"))
        @($r.SuggestedManifestFixes).Cmdlet | Should -Be @('Set-MsixInstalledLocationVirtualization')
        @($r.SuggestedFixups)               | Should -BeNullOrEmpty -Because 'nothing was denied yet'

        Set-MsixFileSystemWriteVirtualization -PackagePath $package -SkipSigning -Confirm:$false 6>$null
        @(Get-MsixStaticAnalysis -PackagePath $package 6>$null).Category | Should -Contain 'ManifestFix:InstalledLocationVirtualization' -Because 'the AppData setting does not help'
        Set-MsixInstalledLocationVirtualization -PackagePath $package -SkipSigning -Confirm:$false 6>$null
        @(Get-MsixStaticAnalysis -PackagePath $package 6>$null).Category | Should -Not -Contain 'ManifestFix:InstalledLocationVirtualization'
    }

    It 'a plugin folder: the setting, or PSF for older builds, and nothing once the package has it' {
        $package = (New-MsixTestFixture -OutputPath (Join-Path $script:Work 'plugins.msix') -Executable 'VFS\ProgramFilesX64\App\app.exe' -Files @(
            @{ Path = 'VFS\ProgramFilesX64\App\plugins\tool\tool.dll'; Bytes = [byte[]](0x4D, 0x5A) }
        )).PackagePath
        $f = @(Get-MsixHeuristicFinding -PackagePath $package 6>$null | Where-Object Category -eq 'PluginDirectory')
        $f.Count             | Should -Be 1
        $f[0].Recommendation | Should -Match ([regex]::Escape("Set-MsixInstalledLocationVirtualization -PackagePath '$package'"))
        $f[0].Recommendation | Should -Match ([regex]::Escape("New-MsixPsfFileRedirectionConfig -Base 'VFS/ProgramFilesX64/App/plugins' -Patterns '.*'"))
        $f[0].Recommendation | Should -Not -Match 'FileSystemWriteVirtualization'

        Set-MsixInstalledLocationVirtualization -PackagePath $package -SkipSigning -Confirm:$false 6>$null
        @(Get-MsixHeuristicFinding -PackagePath $package 6>$null).Category | Should -Not -Contain 'PluginDirectory'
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
        $r.Findings.Category | Should -Not -Contain 'ManifestFix:InstalledLocationVirtualization'

        $fixed = Join-Path $script:Work 'unins-fixed.msix'
        $null = Invoke-MsixAutoFixFromAnalysis -Report $r -PackagePath $fx.PackagePath -OutputPath $fixed -SkipSigning -Confirm:$false 6>$null
        (Get-MsixManifest -Path $fixed).OuterXml | Should -Not -Match 'Virtualization'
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
