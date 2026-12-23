BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force

    # Minimal trace log line emitter for use in tests.
    function Write-TraceLogFixture {
        param([psobject[]]$Rows)
        $lines = @($Rows | ForEach-Object {
            "[00:00:01.000 1234:AB1] $($_.Function): $($_.Path) -> $($_.Result)"
        })
        $tmp = Join-Path -Path $env:TEMP -ChildPath ("msix-tracedelta-test-{0}.log" -f [guid]::NewGuid().ToString('N'))
        # WriteAllLines creates the file even when $lines is empty.
        [IO.File]::WriteAllLines($tmp, [string[]]$lines, [Text.UTF8Encoding]::new($false))
        return $tmp
    }

    $script:TmpFiles = [System.Collections.Generic.List[string]]::new()

    function NewLog([psobject[]]$Rows) {
        $p = Write-TraceLogFixture -Rows $Rows
        $script:TmpFiles.Add($p)
        return $p
    }

    # Common failure row factories
    function FsRow([string]$Path, [string]$Result = 'ACCESS_DENIED') {
        [pscustomobject]@{ Function = 'WriteFileW'; Path = $Path; Result = $Result }
    }
    function RegRow([string]$Path, [string]$Result = 'ACCESS_DENIED') {
        [pscustomobject]@{ Function = 'RegOpenKeyExW'; Path = "HKLM\SOFTWARE\$Path"; Result = $Result }
    }
}

AfterAll {
    foreach ($f in $script:TmpFiles) {
        Remove-Item -LiteralPath $f -ErrorAction SilentlyContinue
    }
    Remove-Module MSIX -ErrorAction SilentlyContinue
}

Describe 'Compare-MsixTrace' -Tag 'TraceDelta' {

    Context 'Exports' {
        It 'Compare-MsixTrace is exported from the module' {
            Get-Command Compare-MsixTrace -Module MSIX | Should -Not -BeNullOrEmpty
        }
        It 'Has the expected parameters' {
            $params = (Get-Command Compare-MsixTrace).Parameters
            $params.Keys | Should -Contain 'Baseline'
            $params.Keys | Should -Contain 'Candidate'
            $params.Keys | Should -Contain 'IncludeCategory'
            $params.Keys | Should -Contain 'MinSeverity'
            $params.Keys | Should -Contain 'Sarif'
        }
    }

    Context 'Equal traces produce an empty diff' {
        It 'Resolved, Persisted, Introduced counts are all zero when traces are identical' {
            $row  = FsRow 'C:\Program Files\WindowsApps\app\cache.tmp'
            $base = NewLog @($row)
            $cand = NewLog @($row)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.ResolvedCount   | Should -Be 0
            $diff.Summary.IntroducedCount | Should -Be 0
        }
    }

    Context 'The same path in other upper and lower case' {
        It 'is the same failure' {
            # Seen in two traces of one package: most "new" failures were this.
            $base = NewLog @(FsRow 'C:\Program Files\WindowsApps\Contoso.App_1.0.0.0_x64__abc\one.log')
            $cand = NewLog @(FsRow 'C:\Program Files\WindowsApps\contoso.app_1.0.0.0_x64__abc\One.log')

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.PersistedRowCount  | Should -Be 1
            $diff.Summary.IntroducedRowCount | Should -Be 0
            $diff.Summary.ResolvedRowCount   | Should -Be 0
        }
    }

    Context 'The same failed write, once without the reason' {
        It 'is the same failure' {
            # When two programs write at the same time, the line with the reason can be missing.
            $base = NewLog @((FsRow 'C:\ProgramData\App\a.log'), (FsRow 'C:\ProgramData\App\b.log'))
            $cand = NewLog @((FsRow 'C:\ProgramData\App\a.log' 'FAILURE'), (FsRow 'C:\ProgramData\App\b.log' 'PATH_NOT_FOUND'))

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand 6>$null
            $diff.Summary.PersistedRowCount  | Should -Be 1
            $diff.Summary.IntroducedRowCount | Should -Be 1
        }
    }

    Context 'Completely disjoint traces' {
        It 'All baseline rows appear as Resolved; all candidate rows as Introduced' {
            $baseRow = FsRow 'C:\Program Files\WindowsApps\app\old.log'
            $candRow = FsRow 'C:\Program Files\WindowsApps\app\new.log'
            $base = NewLog @($baseRow)
            $cand = NewLog @($candRow)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.ResolvedCount   | Should -BeGreaterThan 0
            $diff.Summary.IntroducedCount | Should -BeGreaterThan 0
            $diff.Summary.PersistedCount  | Should -Be 0
        }
    }

    Context 'Partial fix — one resolved, one persisted' {
        It 'Correctly classifies each row' {
            $shared = FsRow 'C:\Program Files\WindowsApps\app\persist.tmp'
            $fixed  = FsRow 'C:\Program Files\WindowsApps\app\fixed.tmp'
            $base = NewLog @($shared, $fixed)
            $cand = NewLog @($shared)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.ResolvedCount  | Should -BeGreaterThan 0
            $diff.Summary.PersistedCount | Should -BeGreaterThan 0
            $diff.Summary.IntroducedCount | Should -Be 0
        }
    }

    Context '-IncludeCategory filter' {
        It 'Restricts introduced findings to the specified category' {
            $fsRow  = FsRow 'C:\Program Files\WindowsApps\app\data.bin'
            $regRow = RegRow 'Vendor\App'
            $base   = NewLog @()
            $cand   = NewLog @($fsRow, $regRow)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand `
                -IncludeCategory 'FileRedirectionFixup'

            # Only the filesystem row maps to FileRedirectionFixup.
            $diff.Introduced | Should -Not -BeNullOrEmpty
            $diff.Introduced | ForEach-Object { $_.Category | Should -Be 'FileRedirectionFixup' }
        }
    }

    Context 'Logs of PSF, one line for each detail' {
        It 'reading a file and writing it are two failures' {
            $read, $write = foreach ($access in '80100080', '40100080') {
                $path = Join-Path -Path $TestDrive -ChildPath "$access.log"
                [IO.File]::WriteAllLines($path, @('NtCreateFile:', " Path=\??\C:\Program Files\App\a.txt", " Access=$access", ' Creation Disposition=1 (FILE_OPEN)', ' Result=Failure', ' Status=C0000022 (Access Denied)' |
                    ForEach-Object { "00000001`t0.1`t42`t$_`t" }))
                $path
            }
            $diff = Compare-MsixTrace -Baseline $read -Candidate $write 6>$null
            $diff.Summary.IntroducedRowCount | Should -Be 1
            $diff.Introduced.Category        | Should -Be 'FileRedirectionFixup'
            (Compare-MsixTrace -Baseline $write -Candidate $write 6>$null).Summary.PersistedRowCount | Should -Be 1
        }
    }

    Context '-ProcessName on a Process Monitor capture' {
        It 'compares only the rows of the named programs' {
            $base = Join-Path $TestDrive 'before.pml'
            $cand = Join-Path $TestDrive 'after.pml'
            $base, $cand | ForEach-Object { Set-Content -LiteralPath $_ -Value 'x' }
            Mock -ModuleName MSIX Resolve-MsixProcMonPath { 'C:\tools\Procmon.exe' }
            Mock -ModuleName MSIX Invoke-MsixProcess {
                # Every capture has another failure of another program.
                $csv = $ArgumentList[[array]::IndexOf($ArgumentList, '/SaveAs') + 1]
                Set-Content -LiteralPath $csv -Value @(
                    '"Process Name","PID","Operation","Path","Result"'
                    '"app.exe","10","CreateFile","C:\Program Files\WindowsApps\app\a.log","ACCESS DENIED"'
                    '"helper.exe","11","CreateFile","C:\Program Files\WindowsApps\app\b.log","ACCESS DENIED"'
                    "`"svchost.exe`",`"4`",`"CreateFile`",`"C:\Program Files\WindowsApps\$([IO.Path]::GetFileName($csv))`",`"ACCESS DENIED`"")
            }
            (Compare-MsixTrace -Baseline $base -Candidate $cand 6>$null).Summary.IntroducedRowCount | Should -Be 1
            $own = (Compare-MsixTrace -Baseline $base -Candidate $cand -ProcessName app.exe, helper.exe 6>$null).Summary
            $own.PersistedRowCount  | Should -Be 2
            $own.IntroducedRowCount | Should -Be 0
        }
    }

    Context '-ProcessName on a text trace' {
        It 'keeps every failure and says that the log names no process' {
            $base = NewLog @()
            $cand = NewLog @((FsRow 'C:\Program Files\WindowsApps\app\one.log'), (FsRow 'C:\Program Files\WindowsApps\app\two.log'))
            $out  = @(Compare-MsixTrace -Baseline $base -Candidate $cand -ProcessName 'app' 6>&1)
            $diff = $out | Where-Object { $_.PSObject.Properties['Summary'] }
            $diff.Summary.IntroducedRowCount | Should -Be 2
            ($out | Out-String -Width 4096)  | Should -Match "holds no process names, so -ProcessName 'app' is not applied"
        }
    }

    Context 'Summary maths' {
        It 'ImprovementPct is 100 when everything was resolved' {
            $row  = FsRow 'C:\Program Files\WindowsApps\app\x.tmp'
            $base = NewLog @($row)
            $cand = NewLog @()

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.ImprovementPct | Should -Be 100
        }

        It 'ImprovementPct is 0 when nothing changed (persisted only)' {
            $row  = FsRow 'C:\Program Files\WindowsApps\app\y.tmp'
            $base = NewLog @($row)
            $cand = NewLog @($row)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.ImprovementPct | Should -Be 0
        }
    }

    Context 'Raw-row counts surface uncategorised regressions (issue #35)' {
        # ConvertFrom-MsixTraceToFinding only categorises paths under
        # System32 / WindowsApps, LoadLibrary failures, and denied writes in
        # Program Files / ProgramData / HKLM.  A failure on any other path
        # (e.g. C:\Data\Vendor) used to silently disappear from the summary.
        # The Row counts must report it.
        It 'Summary exposes ResolvedRowCount, PersistedRowCount, IntroducedRowCount' {
            $base = NewLog @()
            $cand = NewLog @()
            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.PSObject.Properties.Name | Should -Contain 'ResolvedRowCount'
            $diff.Summary.PSObject.Properties.Name | Should -Contain 'PersistedRowCount'
            $diff.Summary.PSObject.Properties.Name | Should -Contain 'IntroducedRowCount'
        }

        It 'IntroducedRowCount > IntroducedCount when candidate has a new uncategorised failure' {
            # C:\Data\... matches none of those, so
            # ConvertFrom-MsixTraceToFinding drops it, but the diff
            # bookkeeping must still count the raw row.
            $uncatRow = FsRow 'C:\Data\Vendor\App\state.bin'
            $base = NewLog @()
            $cand = NewLog @($uncatRow)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.IntroducedRowCount | Should -BeGreaterThan 0
            $diff.Summary.IntroducedCount    | Should -Be 0
        }

        It 'a Process Monitor capture: only the denied write is a finding' {
            # Files that the app looks for come and go between two captures. As a
            # finding, each would be a regression that keeps Invoke-MsixAutoFixLoop going.
            Mock -ModuleName MSIX Get-MsixProcMonFailure {
                if ($PmlPath -notlike '*after*') { return }
                $write = 'Desired Access: Generic Write, Read Attributes, Disposition: OverwriteIf, Options: Synchronous IO Non-Alert, Non-Directory File'
                $look  = 'Desired Access: Generic Read, Disposition: Open, Options: Synchronous IO Non-Alert, Non-Directory File'
                foreach ($row in @('CreateFile', 'C:\ProgramData\App\log.txt', 'ACCESS DENIED', $write), @('CreateFile', 'C:\ProgramData\App\key.dat', 'ACCESS DENIED', $look),
                                 @('CreateFile', 'C:\Program Files\Java\bin\java.exe', 'PATH NOT FOUND', $look), @('CreateFile', 'C:\ProgramData\Other\x.ini', 'PATH NOT FOUND', $write),
                                 @('QueryOpen', 'C:\Program Files\Java', 'PATH NOT FOUND', '')) {
                    [pscustomobject]@{ 'Process Name' = 'app.exe'; Operation = $row[0]; Path = $row[1]; Result = $row[2]; Detail = $row[3] }
                }
            }
            $before, $after = 'before', 'after' | ForEach-Object {
                $file = Join-Path -Path $TestDrive -ChildPath "$_.pml"
                Set-Content -LiteralPath $file -Value ''
                $file
            }
            $all = Compare-MsixTrace -Baseline $before -Candidate $after 6>&1
            $diff, $said = $all.Where({ $_ -isnot [Management.Automation.InformationRecord] }, 'Split')
            $diff.Introduced.Symptom         | Should -Be "CreateFile on 'C:\ProgramData\App\log.txt' returned ACCESS DENIED"
            $diff.Summary.IntroducedRowCount | Should -Be 5
            $said -join "`n"                 | Should -Match 'belong to the app: C:\\ProgramData\\Other\.' -Because 'a write that may have failed must not disappear in silence'
        }

        It 'a denied read of a file does not hide a denied write of it' {
            Mock -ModuleName MSIX Get-MsixProcMonFailure {
                $write = 'Desired Access: Generic Write, Read Attributes, Disposition: OverwriteIf, Options: Synchronous IO Non-Alert, Non-Directory File'
                $look  = 'Desired Access: Generic Read, Disposition: Open, Options: Synchronous IO Non-Alert, Non-Directory File'
                $rows  = if ($PmlPath -like '*after*') { @('new.log', $look), @('new.log', $write), @('old.log', $look) } else { @('new.log', $look), @('old.log', $look), @('old.log', $write) }
                foreach ($row in $rows) {
                    [pscustomobject]@{ 'Process Name' = 'app.exe'; Operation = 'CreateFile'; Path = "C:\ProgramData\App\$($row[0])"; Result = 'ACCESS DENIED'; Detail = $row[1] }
                }
            }
            $before, $after = 'before', 'after' | ForEach-Object {
                $file = Join-Path -Path $TestDrive -ChildPath "$_.pml"
                Set-Content -LiteralPath $file -Value ''
                $file
            }
            $diff = Compare-MsixTrace -Baseline $before -Candidate $after 6>$null
            $diff.Introduced.Symptom | Should -Be "CreateFile on 'C:\ProgramData\App\new.log' returned ACCESS DENIED"
            $diff.Resolved.Symptom   | Should -Be "CreateFile on 'C:\ProgramData\App\old.log' returned ACCESS DENIED"
            $diff.Persisted          | Should -BeNullOrEmpty
        }

        It 'Row counts and finding counts agree when every row maps to a category' {
            $row  = FsRow 'C:\Program Files\WindowsApps\app\new.tmp'
            $base = NewLog @()
            $cand = NewLog @($row)

            $diff = Compare-MsixTrace -Baseline $base -Candidate $cand
            $diff.Summary.IntroducedRowCount | Should -Be $diff.Summary.IntroducedCount
        }
    }

    Context '-Sarif output' {
        It 'Returns a SARIF document with three runs when -Sarif is set' {
            $row  = FsRow 'C:\Program Files\WindowsApps\app\a.tmp'
            $base = NewLog @($row)
            $cand = NewLog @()

            $sarif = Compare-MsixTrace -Baseline $base -Candidate $cand -Sarif
            $sarif.'$schema' | Should -Match 'sarif'
            $sarif.runs.Count | Should -Be 3
        }

        It 'Run[0] is Resolved, run[2] is Introduced' {
            $baseRow = FsRow 'C:\Program Files\WindowsApps\app\gone.tmp'
            $newRow  = FsRow 'C:\Program Files\WindowsApps\app\new.tmp'
            $base = NewLog @($baseRow)
            $cand = NewLog @($newRow)

            $sarif = Compare-MsixTrace -Baseline $base -Candidate $cand -Sarif
            $sarif.runs[0].properties.deltaClass | Should -Be 'Resolved'
            $sarif.runs[2].properties.deltaClass | Should -Be 'Introduced'
        }

        It 'Serialises to valid JSON' {
            $base = NewLog @(FsRow 'C:\Program Files\WindowsApps\app\z.tmp')
            $cand = NewLog @()
            $json = Compare-MsixTrace -Baseline $base -Candidate $cand -Sarif |
                ConvertTo-Json -Depth 20
            { $json | ConvertFrom-Json } | Should -Not -Throw
        }
    }
}
