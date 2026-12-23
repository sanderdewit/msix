BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
}

AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Trace Fixup parser' -Tag 'Trace' {

    Context 'ConvertFrom-MsixTraceLine' {

        It 'Parses a filesystem failure line' {
            $line = '[00:00:01.234 8472:A1B] CreateFileW: \\?\C:\Program Files\WindowsApps\app\app.log -> ACCESS_DENIED'
            $r = ConvertFrom-MsixTraceLine -Line $line
            $r.Function | Should -Be 'CreateFileW'
            $r.Result   | Should -Be 'ACCESS_DENIED'
            $r.Path     | Should -Match 'app\.log'
            $r.Category | Should -Be 'filesystem'
            $r.ProcessId | Should -Be 8472
        }

        It 'Parses a registry SUCCESS line' {
            $line = '[00:00:02.000 8472:A1B] RegOpenKeyExW: HKLM\SOFTWARE\Vendor -> SUCCESS'
            $r = ConvertFrom-MsixTraceLine -Line $line
            $r.Function | Should -Be 'RegOpenKeyExW'
            $r.Result   | Should -Be 'SUCCESS'
            $r.Category | Should -Be 'registry'
        }

        It 'Returns nothing on a non-matching line' {
            ConvertFrom-MsixTraceLine -Line 'some random debug output' | Should -BeNullOrEmpty
        }

        It 'Returns nothing on an empty line' {
            ConvertFrom-MsixTraceLine -Line '' | Should -BeNullOrEmpty
        }
    }

    Context 'Get-MsixTraceFailure' {
        BeforeAll {
            $script:LogPath = Join-Path -Path $env:TEMP -ChildPath "trace-$([guid]::NewGuid().ToString('N').Substring(0,8)).log"
            @(
                '[00:00:01.001 1234:A1] CreateFileW: C:\Windows\SysWOW64\settings.cfg -> NAME_NOT_FOUND'
                '[00:00:01.002 1234:A1] CreateFileW: C:\Program Files\WindowsApps\app\out.log -> ACCESS_DENIED'
                '[00:00:01.003 1234:A1] RegOpenKeyExW: HKLM\SOFTWARE\Foo -> SUCCESS'
                '[00:00:01.004 1234:A1] RegSetValueExW: HKLM\SOFTWARE\Foo\Bar -> ACCESS_DENIED'
                'random unrelated debug output'
            ) | Set-Content -LiteralPath $script:LogPath
        }
        AfterAll { Remove-Item -LiteralPath $script:LogPath -Force -ErrorAction SilentlyContinue }

        It 'Returns only failing rows' {
            $f = Get-MsixTraceFailure -Path $script:LogPath
            $f.Count | Should -Be 3
            $f.Result | Should -Not -Contain 'SUCCESS'
        }

        It 'Drops unparseable lines' {
            $r = Get-MsixTraceOutput -Path $script:LogPath
            $r.Function | Should -Not -Contain $null
        }
    }

    Context 'ConvertFrom-MsixTraceToFinding' {
        It 'Maps WindowsApps writes to FileRedirectionFixup' {
            $f = [pscustomobject]@{
                Function = 'CreateFileW'
                Path     = 'C:\Program Files\WindowsApps\app\out.log'
                Result   = 'ACCESS_DENIED'
                Category = 'filesystem'
                ProcessId= 1; ThreadId='A'
            }
            $finding = ConvertFrom-MsixTraceToFinding -Failures @($f)
            $finding.Category | Should -Be 'FileRedirectionFixup'
            $finding.Severity | Should -Be 'Error'
        }
        It 'Maps SysWOW64 reads to WorkingDirectory' {
            $f = [pscustomobject]@{
                Function = 'CreateFileW'
                Path     = 'C:\Windows\SysWOW64\settings.cfg'
                Result   = 'NAME_NOT_FOUND'
                Category = 'filesystem'
                ProcessId= 1; ThreadId='A'
            }
            $finding = ConvertFrom-MsixTraceToFinding -Failures @($f)
            $finding.Category | Should -Be 'WorkingDirectory'
        }
        It 'Maps HKLM access denied to RegLegacyFixups' {
            $f = [pscustomobject]@{
                Function = 'RegSetValueExW'
                Path     = 'HKLM\SOFTWARE\Foo'
                Result   = 'ACCESS_DENIED'
                Category = 'registry'
                ProcessId= 1; ThreadId='A'
            }
            $finding = ConvertFrom-MsixTraceToFinding -Failures @($f)
            $finding.Category | Should -Be 'RegLegacyFixups'
        }
        It 'an HKLM key that is not there is no finding (<Result>)' -ForEach @(
            @{ Result = 'NAME_NOT_FOUND' }
            @{ Result = 'PATH_NOT_FOUND' }
        ) {
            # Apps look for keys all the time. PSF does not add a missing key.
            $rows = foreach ($path in 'HKLM\SOFTWARE\Foo', 'HKEY_LOCAL_MACHINE\SOFTWARE\Foo') {
                [pscustomobject]@{ Function='RegOpenKeyExW'; Path=$path; Result=$Result; ProcessId=1; ThreadId='A' }
            }
            ConvertFrom-MsixTraceToFinding -Failures $rows | Should -BeNullOrEmpty
        }
        It '<Function> <Path>, <Result>: <Expected>' -ForEach @(
            # A write in the app's folder outside the package. PSF needs that folder.
            @{ Path = 'C:\Program Files\App\log.txt';                          Result = 'ACCESS_DENIED';  Expected = 'VFS/ProgramFilesX64/App/' }
            @{ Path = 'C:\Program Files\App\log.txt';                          Result = 'PATH_NOT_FOUND'; Expected = 'VFS/ProgramFilesX64/App/' }
            @{ Path = '\\?\C:\ProgramData\App\logs\today\log.txt';             Result = 'PATH_NOT_FOUND'; Expected = 'VFS/Common AppData/App/' }
            @{ Path = 'C:/ProgramData/App/log.txt';                            Result = 'ACCESS DENIED';  Expected = 'VFS/Common AppData/App/' }
            @{ Path = 'c:\program files (x86)\App\log.txt';                    Result = 'ACCESS_DENIED';  Expected = 'VFS/ProgramFilesX86/App/' }
            @{ Path = 'C:\Program Files\Common Files\App\log.txt';             Result = 'ACCESS_DENIED';  Expected = 'VFS/ProgramFilesCommonX64/App/' }
            @{ Path = 'C:\Program Files (x86)\Common Files\App\log.txt';       Result = 'ACCESS_DENIED';  Expected = 'VFS/ProgramFilesCommonX86/App/' }
            @{ Path = "C:\ProgramData\Tom's App\log.txt";                      Result = 'ACCESS_DENIED';  Expected = "VFS/Common AppData/Tom's App/" }
            @{ Path = 'C:\ProgramData\Edit++\log.txt';                         Result = 'PATH_NOT_FOUND'; Expected = 'VFS/Common AppData/Edit++/' }
            # Never all of ProgramData, however the app spells the path.
            @{ Path = 'C:\ProgramData\\App\\log.txt';                          Result = 'ACCESS_DENIED';  Expected = 'VFS/Common AppData/App/' }
            @{ Path = 'C:\ProgramData\'; Function = 'CreateDirectoryW';         Result = 'ACCESS_DENIED';  Expected = $null }
            @{ Path = 'C:\ProgramData\..\log.txt';                             Result = 'ACCESS_DENIED';  Expected = $null }
            # Only looked for, not in a folder of an app, or not there.
            @{ Path = 'C:\Program Files\Java\bin\java.exe';                    Result = 'PATH_NOT_FOUND'; Expected = $null }
            # The start of the app's name, as R is of RStudio.
            @{ Path = 'C:\Program Files\Ap\bin\ap.exe';                        Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\Application Data\*'; Function = 'FindFirstFileW'; Result = 'ACCESS_DENIED'; Expected = $null }
            @{ Path = 'C:\Program Files\App\x.dll'; Function = 'GetFileAttributesW';   Result = 'ACCESS_DENIED'; Expected = $null }
            @{ Path = 'C:\Program Files\App\log.txt';                          Result = 'NAME_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\log.txt';                                Result = 'ACCESS_DENIED';  Expected = $null }
            @{ Path = 'C:\Program Files\Common Files\log.txt';                 Result = 'ACCESS_DENIED';  Expected = $null }
            @{ Path = 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\x\y';   Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\Data\App\log.txt';                                   Result = 'ACCESS_DENIED';  Expected = $null }
            @{ Path = 'C:\ProgramData\App\x.txt'; Function = 'GetFileAttributesW'; Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\*';     Function = 'FindFirstFileW';     Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\bin';   Function = 'SetCurrentDirectoryW'; Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\x.cab'; Function = 'LZOpenFileW';        Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\logs';  Function = 'CreateDirectoryW';   Result = 'PATH_NOT_FOUND'; Expected = 'VFS/Common AppData/App/' }
            # An app that makes its folder itself; the same path as a file is not in a folder.
            @{ Path = 'C:\Program Files\App';     Function = 'CreateDirectoryW';   Result = 'ACCESS_DENIED';  Expected = 'VFS/ProgramFilesX64/App/' }
            @{ Path = 'C:\Program Files\App';                                  Result = 'ACCESS_DENIED';  Expected = $null }
            @{ Path = 'C:\Program Files\Common Files'; Function = 'CreateDirectoryW'; Result = 'ACCESS_DENIED'; Expected = $null }
            @{ Path = 'C:\ProgramData\Microsoft\Crypto\RSA\key';               Result = 'ACCESS_DENIED';  Expected = $null }
        ) {
            if (-not $Function) { $Function = 'CreateFileW' }
            $f = @(ConvertFrom-MsixTraceToFinding -AppName 'App 12.1', 'Edit++' -Failures ([pscustomobject]@{ Function=$Function; Path=$Path; Result=$Result; ProcessId=1; ThreadId='A' }))
            if (-not $Expected) { $f.Recommendation -join '' | Should -Not -Match '-Base'; return }
            $f.Count             | Should -Be 1
            $f[0].Category       | Should -Be 'FileRedirectionFixup'
            $f[0].Recommendation | Should -Match ([regex]::Escape("-Base '$($Expected.Replace("'", "''"))' "))
        }
        It 'names the folder on the PC, and keeps every path in it' {
            $rows = foreach ($path in 'C:\ProgramData\Other\log.txt', 'C:\ProgramData\App\log.txt', 'C:\ProgramData\App\log.txt') {
                [pscustomobject]@{ Function='CreateFileW'; Path=$path; Result='PATH_NOT_FOUND'; ProcessId=1; ThreadId='A' }
            }
            $f = @(ConvertFrom-MsixTraceToFinding -Failures $rows -AppName 'App', 'Other')
            $f.Count             | Should -Be 2
            $f[0].Recommendation | Should -Match ([regex]::Escape('C:\ProgramData\Other'))
            $f[1].Recommendation | Should -Match ([regex]::Escape('C:\ProgramData\App'))
            ConvertFrom-MsixTraceToFinding -Failures $rows | Should -BeNullOrEmpty -Because 'without a name, the app may have looked for another program'
        }
        It 'Deduplicates by category + leaf' {
            $f1 = [pscustomobject]@{ Function='CreateFileW'; Path='C:\Program Files\WindowsApps\a.log'; Result='ACCESS_DENIED'; ProcessId=1; ThreadId='A' }
            $f2 = [pscustomobject]@{ Function='CreateFileW'; Path='C:\Program Files\WindowsApps\a.log'; Result='ACCESS_DENIED'; ProcessId=2; ThreadId='B' }
            @(ConvertFrom-MsixTraceToFinding -Failures @($f1, $f2)).Count | Should -Be 1
        }
        It 'keeps a denied write after a search for the same file, in every folder' {
            $app  = 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\VFS\ProgramFilesX64\App'
            $rows = foreach ($path in "$app\app.log", "$app\logs\app.log") {
                foreach ($result in 'NAME_NOT_FOUND', 'ACCESS_DENIED', 'ACCESS_DENIED') {
                    [pscustomobject]@{ Function='CreateFileW'; Path=$path; Result=$result; ProcessId=1; ThreadId='A' }
                }
            }
            (ConvertFrom-MsixTraceToFinding -Failures $rows).Symptom | Should -Be @(
                "CreateFileW on '$app\app.log' returned NAME_NOT_FOUND"
                "CreateFileW on '$app\app.log' returned ACCESS_DENIED"
                "CreateFileW on '$app\logs\app.log' returned ACCESS_DENIED"
            )
        }
    }
}
