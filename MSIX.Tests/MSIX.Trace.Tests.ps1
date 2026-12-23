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

        It 'Returns nothing on an empty line, or none' {
            ConvertFrom-MsixTraceLine -Line '' | Should -BeNullOrEmpty
            $null | ConvertFrom-MsixTraceLine  | Should -BeNullOrEmpty
        }
    }

    Context 'The log that PSF writes, one line for each detail' {
        BeforeAll {
            # Whole calls from two logs of PSF v2026.07.01 in Windows Sandbox, saved with File >
            # Save As in DebugView 5.01. 6536 and 7076 are a test program that writes where it may
            # not. 6924 and 4244 are Notepad++ and WinSCP: they work, so all that fails there is
            # what Windows itself tries. Their lines are mixed.
            $script:PsfLog = Join-Path -Path $PSScriptRoot -ChildPath 'TraceFixup-DebugView.log'
            $script:Lines  = [IO.File]::ReadAllLines($script:PsfLog)
            $script:Own    = 'C:\Program Files\WindowsApps\TProbe.T64_1.0.0.0_x64__7vjhs6cy2dkn0\VFS\ProgramFilesX64\TProbe.T64'
            function Show([psobject[]]$Row) { $Row | ForEach-Object { "$($_.ProcessId) $($_.Function) $($_.Result) $($_.Path)".Replace($script:Own, '<app>') } }
            function Save([string[]]$Line) {
                $path = Join-Path -Path $TestDrive -ChildPath "$([guid]::NewGuid().ToString('N')).log"
                [IO.File]::WriteAllLines($path, $Line)
                $path
            }
            # The text of PSF, as DebugView saves it.
            function Save-TraceLog([string[]]$Text) { Save @($Text | Where-Object { $_ } | ForEach-Object { "00000001`t0.1`t42`t$_`t" }) }
        }

        It 'gives one object for each call, with the full path and the reason' {
            Show (Get-MsixTraceFailure -Path $script:PsfLog 6>$null) | Should -Be @(
                '6536 NtOpenKey NAME_NOT_FOUND HKCU\PSF_READY_MARKER_tprobe.exe'
                '6536 NtCreateFile ACCESS_DENIED <app>\new.log'
                '6536 CreateFile ACCESS_DENIED <app>\new.log'
                '6536 GetFileAttributes EXPECTED_FAILURE <app>\thread-absent.txt'
                '6536 NtOpenFile ACCESS_DENIED <app>\mov.txt'
                '6536 MoveFile ACCESS_DENIED <app>\mov.txt'
                '6536 NtCreateFile PATH_NOT_FOUND C:\ProgramData\TProbe.T64\new.log'
                '6536 CreateFile PATH_NOT_FOUND C:\ProgramData\TProbe.T64\new.log'
                '6536 NtCreateFile PATH_NOT_FOUND C:\ProgramData\TNot.T64\new.log'
                '6536 CreateFile PATH_NOT_FOUND C:\ProgramData\TNot.T64\new.log'
                '6536 NtCreateFile ACCESS_DENIED C:\Program Files\TMade.T64'
                '6536 CreateDirectory ACCESS_DENIED C:\Program Files\TMade.T64'
                # The program only gave 'tprobe-settings.ini'.
                '6536 NtCreateFile NAME_NOT_FOUND C:\Windows\System32\tprobe-settings.ini'
                '6536 CreateFile NAME_NOT_FOUND C:\Windows\System32\tprobe-settings.ini'
                '6536 NtCreateKey ACCESS_DENIED HKLM\SOFTWARE\TProbe.T64\New'
                '6536 NtOpenKey NAME_NOT_FOUND HKLM\SOFTWARE\TProbe.T64\Absent'
                '6536 NtOpenKey ACCESS_DENIED HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
                # The line with the reason of this one is not in the log.
                "7076 NtCreateFile FAILURE $($script:Own.Replace('T64', 'T32').Replace('X64', 'X86'))\append.log"
                '6924 NtQueryValueKey BUFFER_OVERFLOW '
                '6924 NtOpenKey ACCESS_DENIED HKLM\SOFTWARE\Microsoft\SecurityManager\CapAuthz'
                '6924 NtOpenKey NAME_NOT_FOUND HKCU\Software\Classes\Interface\{00000160-0000-0000-C000-000000000046}\ProxyStubClsid32'
                '6924 NtOpenKey NAME_NOT_FOUND HKCU\Software\Classes\Interface\{00000160-0000-0000-C000-000000000046}\ProxyStubClsid32'
                '4244 NtOpenKey ACCESS_DENIED HKLM\System\CurrentControlSet\Services\WinSock2\Parameters'
                '4244 GetFileAttributes EXPECTED_FAILURE C:\Windows\SYSTEM32\\Branding\Basebrd\Basebrd.dll'
                # The last call of each program, in the order in which the programs came.
                '6536 LoadLibrary FAILURE <app>\shipped.txt'
                "7076 CreateFile FAILURE $($script:Own.Replace('T64', 'T32').Replace('X64', 'X86'))\append.log"
                '6924 NtOpenFile NAME_NOT_FOUND C:\Windows\SYSTEM32\UxTheme.dll.Config'
                '4244 GetFileAttributes EXPECTED_FAILURE C:\Windows\system32\dotnet.exe'
            )
        }

        It 'tells reading from writing, and files from keys' {
            $rows = @(Get-MsixTraceFailure -Path $script:PsfLog -ProcessId 6536 6>$null | Where-Object Function -match '^Nt')
            $rows | ForEach-Object { "$($_.Category): $($_.Detail)" } | Should -Be @(
                'registry: Desired Access: Read, Disposition: Open'
                'filesystem: Desired Access: Write'
                'filesystem: Desired Access: Write, Disposition: Open'
                'filesystem: Desired Access: Write'
                'filesystem: Desired Access: Write'
                'filesystem: Desired Access: Read, Options: Directory'
                'filesystem: Desired Access: Read, Disposition: Open'
                'registry: Desired Access: Write'
                'registry: Desired Access: Read, Disposition: Open'
                'registry: Desired Access: Write, Disposition: Open'
            )
            $rows[1].Timestamp | Should -Be '0.13601500'
            $rows[1].Raw       | Should -Match 'Status=C0000022 \(Access Denied\)'
        }

        It 'gives a finding for what the app could not do, and none for what Windows itself tries' {
            $f = Get-MsixTraceFailure -Path $script:PsfLog 6>$null | ConvertFrom-MsixTraceToFinding -AppName 'TProbe.T64' 6>$null
            $f | ForEach-Object { "$($_.Category): $($_.Symptom) [$($_.Evidence)]".Replace($script:Own, '<app>') } | Should -Be @(
                "FileRedirectionFixup: NtCreateFile on '<app>\new.log' returned ACCESS_DENIED [NtCreateFile [6536]]"
                "FileRedirectionFixup: NtOpenFile on '<app>\mov.txt' returned ACCESS_DENIED [NtOpenFile [6536]]"
                "FileRedirectionFixup: NtCreateFile on 'C:\ProgramData\TProbe.T64\new.log' returned PATH_NOT_FOUND [NtCreateFile [6536]]"
                "FileRedirectionFixup: NtCreateFile on 'C:\Program Files\TMade.T64' returned ACCESS_DENIED [NtCreateFile [6536]]"
                "WorkingDirectory: NtCreateFile on 'C:\Windows\System32\tprobe-settings.ini' returned NAME_NOT_FOUND [NtCreateFile [6536]]"
                "RegLegacyFixups: NtCreateKey on 'HKLM\SOFTWARE\TProbe.T64\New' returned ACCESS_DENIED [NtCreateKey [6536]]"
                # A key of Windows, but the program itself opened it. That is not so for those of 6924 and 4244.
                "RegLegacyFixups: NtOpenKey on 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' returned ACCESS_DENIED [NtOpenKey [6536]]"
                "FileRedirectionFixup: NtCreateFile on '$($script:Own.Replace('T64', 'T32').Replace('X64', 'X86'))\append.log' returned FAILURE [NtCreateFile [7076]]"
                "DynamicLibraryFixup: LoadLibrary on '<app>\shipped.txt' returned FAILURE [LoadLibrary [6536]]"
            )
        }

        It 'a name without a folder: a finding when PSF chose the folder in which the app looks (<Root>)' -ForEach @(
            @{ Root = '\\?\C:\Program Files\WindowsApps\App_1.0.0.0_x64__a';          Expected = 'WorkingDirectory' }
            @{ Root = '\??\C:\Windows\System32\';                                    Expected = 'WorkingDirectory' }
            # The app chose this one itself.
            @{ Root = '\??\C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\App\';   Expected = $null }
            # The whole path came from the app.
            @{ Root = $null;                                                          Expected = $null }
        ) {
            $path = Save-TraceLog 'NtCreateFile:', ' Path=', $(if ($Root) { 'app.ini' } else { '\??\C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\app.ini' }),
                $(if ($Root) { " Root=$Root" }), ' Access=80100080', ' Result=Expected Failure', ' Status=C0000034 (Object Name not found)'
            $f = @(Get-MsixTraceFailure -Path $path | ConvertFrom-MsixTraceToFinding)
            $f.Category | Should -Be $Expected
        }

        It 'says how many calls PSF could not write' {
            $said = Get-MsixTraceOutput -Path $script:PsfLog 6>&1 | Where-Object { $_ -is [Management.Automation.InformationRecord] }
            $said -join "`n" | Should -Match 'Warning.*could not write 2 failed call\(s\)'
        }

        It 'reads it as well when DebugView <Name>' -ForEach @(
            @{ Name = 'writes the file itself (/l)';     Change = { '[\\PC]'; $_.TrimEnd("`t") } }
            @{ Name = 'shows the time of the clock';     Change = { $_ -replace '^(\d+)\t[\d.]+', "`$1`t10:34:12.696 AM" } }
            @{ Name = 'is an older version';             Change = { $_ -replace '^(\d+\t[\d.]+)\t(\d+)\t(.*)\t$', '$1 [$2] $3' -replace '^(\d+)\t([\d.]+) ', "`$1`t`$2`t" } }
            @{ Name = 'is an older version, with /l';    Change = { ($_ -replace '^(\d+\t[\d.]+)\t(\d+)\t(.*)\t$', '$1 [$2] $3' -replace '^(\d+)\t([\d.]+) ', "`$1`t`$2`t").TrimEnd() } }
        ) {
            $rows = Get-MsixTraceOutput -Path (Save @($script:Lines | ForEach-Object $Change)) 6>$null
            $rows.Count | Should -Be 28
            Show $rows  | Should -Be (Show (Get-MsixTraceOutput -Path $script:PsfLog 6>$null))
        }

        It 'reads whole lines, with the name of a function behind other text' {
            # Force Carriage Returns off, in the menu Options of DebugView.
            $text = '[r0] PsfRuntime has completed adding all fixups and PSF_READY_MARKER is set.NtCreateFile:',
                ' Path=\??\C:\ProgramData\App\new.log',
                ' Access=40100080 (FILE_READ_ATTRIBUTES | SYNCHRONIZE | GENERIC_WRITE)',
                ' Creation Disposition=5 (FILE_OVERWRITE_IF)',
                ' Result=Failure',
                ' Status=C0000022 (Access Denied)',
                'CreateFile:',
                ' Path=C:\ProgramData\App\new.log',
                ' Result=Failure'
            Show (Get-MsixTraceOutput -Path (Save-TraceLog $text) 6>$null) | Should -Be @(
                '42 NtCreateFile ACCESS_DENIED C:\ProgramData\App\new.log', '42 CreateFile ACCESS_DENIED C:\ProgramData\App\new.log')
        }

        It 'leaves out a call with a piece of another one in its path, and says so' {
            # Two programs at the same time, with Force Carriage Returns off.
            $path = Save-TraceLog 'CreateFile:', ' Path=C:\ProgramData\App\\??\C:\ProgramData\Other\b.log', ' Result=Failure',
                'NtOpenKey:', ' Path= Access=40100080SOFTWARE\App', ' Root=\REGISTRY\MACHINE', ' Result=Failure', ' Status=C0000022 (Access Denied)',
                'CreateFile:', ' Path=C:\ProgramData\App\c.log', ' Result=Failure'
            $all = @(Get-MsixTraceOutput -Path $path 6>&1)
            Show ($all | Where-Object Function) | Should -Be '42 CreateFile FAILURE C:\ProgramData\App\c.log'
            "$all" | Should -Match 'Warning.*lines of two programs are mixed.*2 are left out.*Force Carriage Returns'
        }

        It 'keeps a call of which PSF cannot write the reason, and says so' {
            # PSF fails on the text of the error in the language of Windows, such as Russian.
            $path = Save-TraceLog 'NtCreateFile:', ' Path=', '\??\C:\ProgramData\App\a.log', ' Access=40100080', ' Result=Failure', 'NtCreateFile logging failure',
                'CreateFile:', ' Path=C:\ProgramData\App\a.log', ' Access=40000000', ' Result=Failure'
            $all = @(Get-MsixTraceOutput -Path $path 6>&1)
            Show ($all | Where-Object Function) | Should -Be '42 NtCreateFile FAILURE C:\ProgramData\App\a.log', '42 CreateFile FAILURE C:\ProgramData\App\a.log'
            "$all" | Should -Match 'Warning.*could not write why 1 call\(s\) failed.*language of this Windows'
            $f = @($all | Where-Object Function | ConvertFrom-MsixTraceToFinding -AppName 'App')
            $f.Category | Should -Be 'FileRedirectionFixup'
        }

        It 'keeps the calls apart that PSF writes in another way' {
            # It gives SetFileAttributes the name of GetFileAttributes. It lists the variables for a
            # program that starts. And what comes right behind NtOpenKey is of a function without a name.
            $path = Save-TraceLog 'GetFileAttributes:', ' Path=C:\App\a.txt', ' Attributes=00000002', ' (', 'FILE_ATTRIBUTE_HIDDEN', ')', ' Result=Failure',
                'CreateProcess:', ' Application Name=C:\Program Files\WindowsApps\App\tool.exe', ' Environment:', '  Path=C:\Tools', '  Result=Success', '  Folder=C:\Data:', ' Result=Failure',
                'NtOpenKey:', ' Path=', 'SOFTWARE\App', ' Root=\REGISTRY\MACHINE', ' Access=00020019', ' Result=Expected Failure', ' Status=C0000034 (Object Name not found)',
                ' Calling Module=C:\Windows\System32\KERNELBASE.dll', ' Options=00000000', ' Access=000F003F', ' Result=Failure', ' Calling Module=C:\App\app.exe'
            $rows = Get-MsixTraceOutput -Path $path
            Show $rows | Should -Be '42 SetFileAttributes FAILURE C:\App\a.txt', '42 CreateProcess FAILURE C:\Program Files\WindowsApps\App\tool.exe', '42 NtOpenKey NAME_NOT_FOUND HKLM\SOFTWARE\App'
            $rows[2].Detail | Should -Be 'Desired Access: Read, Disposition: Open'
            $rows[2].Raw    | Should -Match 'Calling Module=C:\\App\\app\.exe\s*$'
            # Starting a program is not writing.
            $rows | ConvertFrom-MsixTraceToFinding | Should -BeNullOrEmpty
        }

        It 'takes the reason only from the call of Windows for the same path' {
            # CreateFile and CreateDirectory call NtCreateFile, GetFileAttributes does not.
            $path = Save-TraceLog @($(foreach ($given in '\??\C:\One\app.ini', 'Two\app.ini') {
                'NtCreateFile:', " Path=$given", $(if ($given[0] -ne '\') { ' Root=\??\C:\Work' }), ' Result=Expected Failure', ' Status=C0000034 (Object Name not found)'
            }) + $(foreach ($given in 'C:\One\app.ini', 'app.ini', 'Two/app.ini') { 'GetFileAttributes:', " Path=$given", ' Result=Expected Failure' }))
            Show (Get-MsixTraceOutput -Path $path | Where-Object Function -eq 'GetFileAttributes') | Should -Be @(
                '42 GetFileAttributes EXPECTED_FAILURE C:\One\app.ini', '42 GetFileAttributes EXPECTED_FAILURE app.ini', '42 GetFileAttributes NAME_NOT_FOUND C:\Work\Two\app.ini')
        }

        It 'shows the keys of the user as HKCU (<Sid>)' -ForEach @(
            @{ Sid = 'S-1-5-21-2047949552-857980807-821054962-1000' }
            @{ Sid = 'S-1-12-1-2047949552-857980807-821054962-1000' }
        ) {
            $path = Save-TraceLog @(foreach ($given in "\REGISTRY\USER\$Sid\Software\App", "\REGISTRY\USER\${Sid}_Classes\App", '\REGISTRY\USER\S-1-5-18\App') {
                'NtOpenKey:', ' Path=', $given, ' Result=Failure', ' Status=C0000022 (Access Denied)' })
            (Get-MsixTraceOutput -Path $path).Path | Should -Be 'HKCU\Software\App', 'HKCU\Software\Classes\App', '\REGISTRY\USER\S-1-5-18\App'
        }

        It 'reads a letter with an accent (<Name>)' -ForEach @(
            @{ Name = 'in the code page of Windows, as DebugView writes it'; CodePage = 0 }
            @{ Name = 'in UTF-8'; CodePage = 65001 }
        ) {
            $file = "C:\ProgramData\Caf$([char]0xE9)\app.log"
            $path = Join-Path $TestDrive 'accent.log'
            $text = 'CreateFile:', " Path=$file", ' Result=Failure' | ForEach-Object { "00000001`t0.1`t42`t$_`t" }
            [IO.File]::WriteAllBytes($path, [Text.Encoding]::GetEncoding($CodePage).GetBytes($text -join "`r`n"))
            (Get-MsixTraceOutput -Path $path).Path | Should -Be $file
        }

        It 'a log without a call of PSF: says so (<Name>)' -ForEach @(
            @{ Name = 'other output'; Line = "00000001`t0.1`t42`tLoading settings from C:\App: 3 found`t", 'Path=C:\App' }
            @{ Name = 'empty';        Line = @() }
        ) {
            $path = Save $Line
            $all  = @(Get-MsixTraceFailure -Path $path 6>&1)
            $all.Count | Should -Be 1
            "$all"     | Should -Match "Warning.*No call of PSF's TraceFixup in '$([regex]::Escape($path))'"
        }

        It 'says nothing when there are calls, but not of the process that was asked for' {
            Get-MsixTraceOutput -Path (Save '[00:00:01.234 8472:A1B] CreateFileW: C:\App\app.log -> SUCCESS') -ProcessId 1 6>&1 | Should -BeNullOrEmpty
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
        It 'denied access to <Path>, <Caller>: <Expected>' -ForEach @(
            @{ Path = 'HKLM\SOFTWARE';                                                  Expected = 'RegLegacyFixups' }
            @{ Path = 'HKEY_LOCAL_MACHINE\Software\WOW6432Node\App';                   Expected = 'RegLegacyFixups' }
            @{ Path = 'HKLM\SOFTWARE\Microsoftware';                                   Expected = 'RegLegacyFixups' }
            # Windows itself asks for these in every app that shows a window or uses the network.
            @{ Path = 'HKLM\SOFTWARE\Microsoft\SecurityManager\CapAuthz';              Expected = $null }
            @{ Path = 'HKLM\SOFTWARE\WOW6432Node\Microsoft';                           Expected = $null }
            @{ Path = 'HKLM\System\CurrentControlSet\Services\WinSock2\Parameters';    Expected = $null; Caller = 'C:\Windows\System32\ws2_32.dll' }
            # The app does it itself.
            @{ Path = 'HKLM\SOFTWARE\Microsoft\App'; Expected = 'RegLegacyFixups'; Caller = 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\app.exe' }
            @{ Path = 'HKLM\SYSTEM\App';             Expected = 'RegLegacyFixups'; Function = 'RegCreateKeyExW' }
        ) {
            $raw  = 'NtOpenKey:', ' Calling Module=C:\Windows\System32\KERNELBASE.dll', $(if ($Caller) { " Calling Module=$Caller" }) -join "`n"
            $all  = @(ConvertFrom-MsixTraceToFinding -Failures ([pscustomobject]@{
                Function = $(if ($Function) { $Function } else { 'NtOpenKey' }); Path=$Path; Result='ACCESS_DENIED'; ProcessId=1; ThreadId='A'; Raw=$raw }) 6>&1)
            ($all | Where-Object Category).Category | Should -Be $Expected
            # The log names a key that gives no finding.
            "$all" -match ([regex]::Escape($Path) + '\.$') | Should -Be (-not $Expected)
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
            # A folder that is not in the package, as it is empty there. PSF makes it.
            @{ Path = 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\x\y';   Result = 'PATH_NOT_FOUND'; Expected = 'x/' }
            @{ Path = 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\x\y'; Function = 'GetFileAttributesW'; Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__a\y';     Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\Data\App\log.txt';                                   Result = 'ACCESS_DENIED';  Expected = $null }
            @{ Path = 'C:\ProgramData\App\x.txt'; Function = 'GetFileAttributesW'; Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\*';     Function = 'FindFirstFileW';     Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\bin';   Function = 'SetCurrentDirectoryW'; Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\bin';   Function = 'AddDllDirectory';      Result = 'PATH_NOT_FOUND'; Expected = $null }
            @{ Path = 'C:\ProgramData\App\x.exe'; Function = 'CreateProcessW';       Result = 'PATH_NOT_FOUND'; Expected = $null }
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
            # Only looking for a file is no write, so that gives no finding.
            (ConvertFrom-MsixTraceToFinding -Failures $rows).Symptom | Should -Be @(
                "CreateFileW on '$app\app.log' returned ACCESS_DENIED"
                "CreateFileW on '$app\logs\app.log' returned ACCESS_DENIED"
            )
        }
    }
}
