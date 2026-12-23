# =============================================================================
# Trace Fixup output parser
# -----------------------------------------------------------------------------
# Reads the log of PSF's TraceFixup.dll: what it gives to OutputDebugString, as
# DebugView saves it. PSF writes a call in many pieces, and each piece is a line of
# its own, behind a number, the time and the process id. Cut from a real log (PSF
# v2026.07.01, DebugView 5.01; the columns have a tab between them):
#
#   00000070  0.10557730  5436  NtCreateFile:
#   00000071  0.10563710  5436   Path=
#   00000072  0.10568800  5436  \??\C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\app.log
#   00000079  0.10584130  5436   Access=40100080
#   00000098  0.10658380  5436   Creation Disposition=5 (
#   00000108  0.10682560  5436   Result=Failure
#   00000109  0.10685210  5436   Status=C0000022 (Access Denied)
#   00000110  0.10688560  5436   Calling Module=C:\Windows\System32\KERNELBASE.dll
#   00000111  0.10700650  5436  CreateFile:
#   00000112  0.10704730  5436   Path=C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\app.log
#   00000113  0.10707920  5436   Access=40000000
#   00000130  0.10738020  5436   Result=Failure
#   00000131  0.10740330  5436   Calling Module=C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\app.exe
#
# So the function of Windows itself (NtCreateFile) comes first, with the reason. Of
# the function that the app called, PSF only writes that it failed. Of a registry
# function (RegOpenKeyEx) it does not even write the name: its lines, with the program
# or DLL that called it, are right behind those of NtOpenKey.
#
# There is no reason for a .dll, for which PSF does not log NtCreateFile, and on a
# Windows in a language such as Polish or Japanese, of which PSF cannot write the text.
#
# The lines of several programs are mixed, and when two programs write at the same
# moment, a line can be missing.
#
# A call on one line is read as well:
#
#   [00:00:01.234 8472:A1B] CreateFileW: C:\Program Files\WindowsApps\App\app.log -> ACCESS_DENIED
# =============================================================================

$script:_TraceLineRegex = [regex]'(?<func>[A-Za-z_][A-Za-z0-9_]+(?:[AW]|Ex[AW]?)?):\s*(?<path>.+?)\s*->\s*(?<result>[A-Z_][A-Z0-9_]+)'
$script:_TraceHeadRegex = [regex]'\[(?:(?<ts>[\d:.]+)\s+)?(?<pid>\d+)?(?::(?<tid>[0-9A-Fa-f]+))?\]'

# Why a call failed, in the words of the one-line form: by NTSTATUS and Win32 error.
# The text that PSF writes behind the code is in the language of Windows.
$script:_TraceReason = & {
    $names = @{}
    foreach ($reason in 'ACCESS_DENIED C0000022 5', 'NAME_NOT_FOUND C0000034 2', 'PATH_NOT_FOUND C000003A 3', 'NAME_COLLISION C0000035 80 183',
        'NAME_INVALID C0000033 123', 'SHARING_VIOLATION C0000043 32', 'DELETE_PENDING C0000056', 'NOT_A_DIRECTORY C0000103 267', 'IS_DIRECTORY C00000BA',
        'DIRECTORY_NOT_EMPTY C0000101 145', 'CANNOT_DELETE C0000121', 'WRITE_PROTECTED C00000A2 19', 'PRIVILEGE_NOT_HELD C0000061 1314',
        'KEY_DELETED C000017C 1018', 'INVALID_HANDLE C0000008 6', 'INVALID_PARAMETER C000000D 87', 'BUFFER_OVERFLOW 80000005 234',
        'BUFFER_TOO_SMALL C0000023 122', 'NO_MORE_ENTRIES 8000001A 259', 'NO_MORE_FILES 80000006 18', 'MODULE_NOT_FOUND 126', 'BAD_EXE_FORMAT 193') {
        $name, $codes = -split $reason
        foreach ($code in $codes) { $names[$code] = $name }
    }
    $names
}

function _MsixNewTraceRow {
    param([string]$Function, [string]$Path, [string]$Result, [string]$Timestamp, [string]$ProcessId, [string]$ThreadId, [string]$Detail, [string]$Raw)

    # By the name of the function. NtCreateFile and NtOpenKey are of Windows itself.
    $category = switch -Regex ($Function) {
        '^(Reg|Nt.*Key)'                                                    { 'registry'; break }
        'File|Directory|HardLink|SymbolicLink'                              { 'filesystem'; break }
        '^(LoadLibrary|LoadPackagedLibrary|GetModuleHandle|GetProcAddress)' { 'module-load'; break }
        default                                                             { 'other' }
    }
    [pscustomobject]@{
        Timestamp = $Timestamp
        ProcessId = $(if ($ProcessId) { [int]$ProcessId })
        ThreadId  = $ThreadId
        Function  = $Function
        Category  = $category
        Path      = $Path
        Result    = $Result
        Detail    = $Detail
        Raw       = $Raw
    }
}

function _MsixConvertTraceCall {
    <#
    The row for a call in the log of PSF, or nothing when the log does not say how the
    call ended. -Reason has the failures of Windows' own functions in the same process
    by file name, for the functions of which PSF does not write why they failed.
    -Mixed gets the paths with a piece of another line in them, which have no row.
    #>
    param([hashtable]$Call, [hashtable]$Reason, [System.Collections.Generic.List[string]]$Mixed)

    $part     = $Call.Part
    $function = $Call.Function
    # PSF gives both the same name. Only this one has the attributes before the result.
    if ($function -eq 'GetFileAttributes' -and $part['Attributes']) { $function = 'SetFileAttributes' }
    $code = foreach ($name in 'Status', 'Last Error', 'Error', 'HResult') { if ($part[$name]) { $part[$name].Split(' ')[0]; break } }
    if (-not $code -and -not $part['Result']) { return }

    # What the call was about: of two files, first the one that it writes. As people
    # write it: C:\x for \??\C:\x, HKLM\x for \REGISTRY\MACHINE\x, and HKCU\x for
    # \REGISTRY\USER\<SID>\x.
    $paths = @(foreach ($name in 'Path', 'File Name', 'Search Path', 'Destination', 'To', 'Symlink', 'Replaced File', 'Application Name', 'Source', 'From', 'Value Name') {
        if ($part[$name]) { $part[$name] }
    })
    foreach ($name in 'Sub Key', 'Root', 'Key') {
        if ($part[$name]) { $paths = @(($part[$name].TrimEnd('\') + "\$($paths[0])").TrimEnd('\')) }
    }
    $paths = @(foreach ($p in $paths) {
        if (-not $p.StartsWith('\')) { $p; continue }
        $p -replace '^\\[\\?]\?\\UNC\\', '\\' -replace '^\\[\\?]\?\\' -replace '^\\REGISTRY\\MACHINE(?=\\|$)', 'HKLM' `
            -replace '^\\REGISTRY\\USER\\S-1-(5-21|12-1)-[\d-]+_Classes(?=\\|$)', 'HKCU\Software\Classes' -replace '^\\REGISTRY\\USER\\S-1-(5-21|12-1)-[\d-]+(?=\\|$)', 'HKCU'
    })
    $path = $paths[0]
    if ($path -match '(^|\\) [A-Z][A-Za-z ]*=|.\\\?\?\\') { $Mixed.Add($path); return }

    if ($code) {
        if ($code -match '^8007(....)$') { $code = [string][Convert]::ToInt32($matches[1], 16) }
        $result = if ($script:_TraceReason[$code]) { $script:_TraceReason[$code] } else { "ERROR_$code" }
        if ($path) { $Reason["$($path.Split('\')[-1])|$($part['Result'])"] = $path, $result, $part['Path'] }
    } else {
        $result = $part['Result'].ToUpperInvariant().Replace(' ', '_')
        # Windows got the same path from the app: a full one, or only a name.
        foreach ($p in $paths) {
            $p     = $p.Replace('/', '\')
            $known = "$($p.Split('\')[-1])|$($part['Result'])"
            if ($Reason[$known] -and $p -in $Reason[$known][0, 2]) { $path, $result = $Reason[$known][0, 1]; $Reason.Remove($known); break }
        }
    }

    # How a file or a key was opened, in the words of Process Monitor, so that
    # _MsixTestReadCall can tell reading from writing. The numbers for this of
    # Windows' own functions are not those of CreateFile.
    $detail = if ($part['Access'] -match '^[0-9A-F]{8}') {
        # The rights to write, to delete, and to change the owner or the permissions.
        # For a key one of the bits is something else: to hear about changes.
        $write = [Convert]::ToInt64($matches[0], 16) -band $(if ($function -like '*Key*') { 0x500D0026 } else { 0x500D0156 })
        $open  = $function -like 'NtOpen*' -or $part['Creation Disposition'] -like '1*' -or $part['Disposition'] -like '3*'
        $dir   = $function -like 'Nt*File' -and $part['Options'] -match '^[0-9A-F]{7}[13579BDF]'
        "Desired Access: $(if ($write) { 'Write' } else { 'Read' })$(if ($open) { ', Disposition: Open' })$(if ($dir) { ', Options: Directory' })"
    }

    _MsixNewTraceRow -Function $function -Path $path -Result $result -Timestamp $Call.Timestamp -ProcessId $Call.ProcessId -Detail $detail -Raw ($Call.Raw -join "`n")
}

function ConvertFrom-MsixTraceLine {
    <#
    .SYNOPSIS
        Turns the lines of a Trace Fixup log into objects, one for each call.

    .DESCRIPTION
        Accepts the text that PSF's TraceFixup.dll writes, as DebugView saves it.
        There a call is many lines: the name of the function, its details, and how
        it ended. So send all lines of the log through the pipeline, in their order.
        A call on one line, 'Func: <path> -> RESULT', is read as well.

        Lines that are not of a call give nothing, so a log with the output of other
        programs is fine.

        PSF writes no call of which it cannot write the path, such as one with
        Chinese letters. A warning says how many there are, and another one when the
        lines of two programs are mixed.

    .PARAMETER Line
        Lines of the log, in their order. Pipeline input is supported, so an entire
        file can be streamed via Get-Content | ConvertFrom-MsixTraceLine.

    .OUTPUTS
        [pscustomobject] with Timestamp, ProcessId, ThreadId, Function, Category,
        Path, Result, Detail and Raw.
          Function   As PSF writes it. NtCreateFile is what Windows itself calls to
                     open or create a file: it has the reason of a failure. For the
                     registry there are only such functions, like NtOpenKey.
          Category   filesystem, registry, module-load or other.
          Result     SUCCESS or the reason: ACCESS_DENIED, NAME_NOT_FOUND and so on.
                     When the log does not have it: EXPECTED_FAILURE for a file,
                     folder or key that is not there or exists already, and FAILURE
                     for any other, which is mostly "access denied".
          Detail     Whether a file or key was opened to read or to write.
          ThreadId   Only from a call on one line: the log of PSF does not have it.

    .EXAMPLE
        Get-Content .\debugview.log | ConvertFrom-MsixTraceLine |
            Where-Object Category -eq 'filesystem'

    .EXAMPLE
        '[00:00:01.234 8472:A1B] CreateFileW: C:\Program Files\WindowsApps\app\log.txt -> ACCESS_DENIED' |
            ConvertFrom-MsixTraceLine
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [AllowNull()]
        [AllowEmptyString()]
        [string[]]$Line
    )
    BEGIN {
        $calls   = [ordered]@{}    # by process id: the call of which lines can still follow
        $reasons = @{}             # by process id: see _MsixConvertTraceCall
        $lost    = 0
        $silent  = 0
        $mixed   = [System.Collections.Generic.List[string]]::new()
        $tab     = [char[]]"`t"
    }
    PROCESS {
        # Logs have hundreds of thousands of lines, so nothing here that is slow.
        foreach ($l in $Line) {
            if ($l.Contains('->')) {
                $m = $script:_TraceLineRegex.Match($l)
                if ($m.Success) {
                    $head = $script:_TraceHeadRegex.Match($l).Groups
                    _MsixNewTraceRow -Function $m.Groups['func'].Value -Path $m.Groups['path'].Value.Trim() -Result $m.Groups['result'].Value `
                        -Timestamp $head['ts'].Value -ProcessId $head['pid'].Value -ThreadId $head['tid'].Value -Raw $l
                    continue
                }
            }

            # The columns of DebugView: number, time, process id, text. Older versions
            # write the process id as [1234], and without the option "Win32 PIDs" there
            # is none. File > Save As ends a line with a tab.
            $number, $time, $procId, $text = $l.Split($tab, 4)
            if (-not $text -or $procId.StartsWith('[')) {
                $null = $l -match '^(?:\d+\t(?<time>[^\t]*)\t)?(?:\[(?<id>\d+)\] ?)?(?<text>.*)$'
                $time, $procId, $text = "$($matches['time'])", "$($matches['id'])", "$($matches['text'])"
            }
            $text = $text.TrimEnd()
            $call = $calls[$procId]

            if ($call -and $text.Contains(' logging failure')) {
                # PSF could not write this call further. With a result, only the reason
                # is missing: PSF writes that in the language of Windows.
                if ($call.Part['Result']) {
                    $call.Done = $true
                    if ($call.Function -like 'Nt*' -and -not $call.Part['Status']) { $silent++ }
                } else { $calls.Remove($procId); $call = $null; $lost++ }
                $text = $text -creplace '^.* logging failure'
            }
            if ($text.EndsWith(':') -and -not ($call -and $call.Open) -and $text -cmatch '^(?!\s\s)(?:.*\W)?((?!Environment:)(?:LZ|[A-Z][a-z])\w+):$') {
                # The name of a function, sometimes right behind other text. Not a variable
                # for the program that CreateProcess starts: those have two tabs before them.
                if (-not $reasons.ContainsKey($procId)) { $reasons[$procId] = @{} }
                if ($call) { _MsixConvertTraceCall -Call $call -Reason $reasons[$procId] -Mixed $mixed }
                $calls[$procId] = @{ Function = $matches[1]; Timestamp = $time; ProcessId = $procId; Part = @{}; Open = $null; Done = $false; Raw = [System.Collections.Generic.List[string]]@($l) }
            } elseif (-not $call) {
                continue
            } elseif (-not $call.Done -and $text.Contains('=') -and $text -cmatch '^(?:\[\w+\])?\s([A-Z][A-Za-z ]*)=(.*)$') {
                # A detail, with one tab before it. Its value can be on the next line.
                # Behind the result, only the reason still belongs to this call. What
                # follows then is of a function without a name.
                $name = $matches[1]
                if ($call.Part['Result'] -and $name -notin 'Status', 'Last Error', 'Error', 'HResult', 'Calling Module') { $call.Done = $true }
                else {
                    $call.Part[$name] = $matches[2]
                    $call.Open = if (-not $matches[2]) { $name }
                }
                $call.Raw.Add($l)
            } else {
                if ($call.Open) { $call.Part[$call.Open] = $text; $call.Open = $null }
                $call.Raw.Add($l)
            }
        }
    }
    END {
        foreach ($call in $calls.Values) { _MsixConvertTraceCall -Call $call -Reason $reasons[$call.ProcessId] -Mixed $mixed }
        if ($mixed.Count) {
            Write-MsixLog -Level Warning -Message ("The lines of two programs are mixed in this trace log, so calls are missing or wrong ($($mixed.Count) are left out). " +
                "Turn on Options > Force Carriage Returns in DebugView, and make the log again.")
        } elseif ($silent) {
            Write-MsixLog -Level Warning -Message ("PSF could not write why $silent call(s) failed: it cannot write that in the language of this Windows. " +
                'So a missing folder looks the same as a missing file, and findings can be missing. A log from a Windows in English has them.')
        }
        if ($lost) {
            Write-MsixLog -Level Warning -Message "PSF could not write $lost failed call(s) to the trace log: it cannot write a path with letters such as Chinese or Russian ones."
        }
    }
}


function _MsixGetLogEncoding {
    # What Get-Content needs as -Encoding for a file without a byte order mark: DebugView
    # writes the code page of Windows, but a log can be UTF-8 too. Without this, PowerShell 7
    # reads no letter such as e with an accent from the first one, and 5.1 not from the second.
    param([string]$Path)

    $buffer = [char[]]::new(65536)
    $file   = [IO.File]::Open($Path, 'Open', 'Read', 'ReadWrite, Delete')    # DebugView can still have it open
    $reader = [IO.StreamReader]::new($file, [Text.UTF8Encoding]::new($false, $true))
    try {
        while ($reader.ReadBlock($buffer, 0, $buffer.Length)) { }
        'UTF8'
    } catch [Text.DecoderFallbackException] {
        if ($PSVersionTable.PSEdition -eq 'Core') { [Text.Encoding]::GetEncoding(0) } else { 'Default' }
    } finally {
        $reader.Dispose()
    }
}


function Get-MsixTraceOutput {
    <#
    .SYNOPSIS
        Reads a log of PSF's TraceFixup, saved by DebugView, into objects.

    .DESCRIPTION
        Streams the file through ConvertFrom-MsixTraceLine and applies the
        optional ProcessId / FunctionPattern filters. Lines of other programs
        are dropped. When there is no call of TraceFixup in the log at all, a
        warning says so. Use Get-MsixTraceFailure to narrow further to
        non-success rows.

        See docs/fixup-Trace.md for how to capture and save a log.

    .PARAMETER Path
        Path to the saved log: File > Save As in DebugView, or the file that it
        writes itself (dbgview64.exe /l <file>).

    .PARAMETER ProcessId
        Optional filter on process id, which DebugView writes on each line.

    .PARAMETER FunctionPattern
        Optional regex matched against Function (e.g. 'File$'). For registry calls
        only, filter on Category: their functions are NtOpenKey, NtSetValueKey etc.

    .OUTPUTS
        [pscustomobject] one per call. Same shape as ConvertFrom-MsixTraceLine.

    .EXAMPLE
        Get-MsixTraceOutput -Path C:\debug\app.log | Format-Table

    .EXAMPLE
        # Registry activity only, for a specific process
        Get-MsixTraceOutput -Path .\app.log -ProcessId 8472 | Where-Object Category -eq 'registry'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [int]$ProcessId,
        [string]$FunctionPattern
    )

    if (-not (Test-Path -LiteralPath $Path)) { throw "Trace log not found: $Path" }

    $calls = 0
    $encoding = _MsixGetLogEncoding -Path (Convert-Path -LiteralPath $Path)
    Get-Content -LiteralPath $Path -ReadCount 1000 -Encoding $encoding | ConvertFrom-MsixTraceLine | Where-Object {
        $calls++
        (-not $ProcessId -or $_.ProcessId -eq $ProcessId) -and
        (-not $FunctionPattern -or $_.Function -match $FunctionPattern)
    }
    if (-not $calls) {
        Write-MsixLog -Level Warning -Message ("No call of PSF's TraceFixup in '$Path', so nothing is known from this log. " +
            'Check that the package was made with Add-MsixDiagnosticTrace, that the app started, and that DebugView was capturing at that time.')
    }
}


function Get-MsixTraceFailure {
    <#
    .SYNOPSIS
        Filters Get-MsixTraceOutput to only the rows whose Result indicates a
        failure (anything other than SUCCESS / NO_ERROR / ERROR_SUCCESS, or
        INDETERMINATE: PSF cannot tell).

    .DESCRIPTION
        Convenience wrapper around Get-MsixTraceOutput that drops successful
        operations, leaving the rows most useful for diagnosing fixup needs.
        Feed the output into ConvertFrom-MsixTraceToFinding to produce the
        same finding shape that Get-MsixStaticAnalysis emits.

    .PARAMETER Path
        Trace log path.

    .PARAMETER ProcessId
        Optional filter forwarded to Get-MsixTraceOutput.

    .PARAMETER FunctionPattern
        Optional regex forwarded to Get-MsixTraceOutput.

    .OUTPUTS
        [pscustomobject] one per failing trace row.

    .EXAMPLE
        Get-MsixTraceFailure -Path .\app.log | Format-Table Function, Path, Result

    .EXAMPLE
        # Identify only registry-side failures
        Get-MsixTraceFailure -Path .\app.log | Where-Object Category -eq 'registry'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Path,
        [int]$ProcessId,
        [string]$FunctionPattern
    )

    Get-MsixTraceOutput -Path $Path -ProcessId $ProcessId -FunctionPattern $FunctionPattern |
        Where-Object { $_.Result -notin '', 'SUCCESS', 'NO_ERROR', 'ERROR_SUCCESS', 'INDETERMINATE' }
}


function ConvertFrom-MsixTraceToFinding {
    <#
    .SYNOPSIS
        Converts trace failures into the same finding shape that
        Get-MsixStaticAnalysis emits, so they can be merged into a
        compatibility report.

    .DESCRIPTION
        Maps observed paths/results to the appropriate fixup category:
          - Path under System32/SysWOW64       => WorkingDirectory
          - A name without a folder, not found
            in the root of the package, which
            is where PSF starts an app         => WorkingDirectory
          - Write under WindowsApps + access
            denied or path not found           => FileRedirectionFixup
          - C:\Program Files\<app> or
            C:\ProgramData\<app> + access denied
            or path not found                  => FileRedirectionFixup for
                                                  that folder
          - Registry HKLM + access denied      => RegLegacyFixups
          - LoadLibrary failure                => DynamicLibraryFixup (manual)

        FAILURE, for a call that writes, counts as access denied: PSF has another
        word for what is not there or exists already.

        Windows itself makes calls that fail in every app, so these are left out:
          - a file in System32 of which the log of PSF shows that the app did not
            give only a name
          - a key in HKLM\SOFTWARE\Microsoft, or outside HKLM\SOFTWARE, when the log
            of PSF does not show that the app itself opened it. The log of this
            module names those keys.

        There is one finding per category and file name, and one per path where
        a write failed: an app often looks for its log before it creates it.
        Rows that don't fit any category are dropped.

        An app that looks for another program can also get "path not found". So for
        C:\Program Files and C:\ProgramData that only counts with -AppName, and the
        log names the folders that were left out.

    .PARAMETER Failures
        Output of Get-MsixTraceFailure. Accepts pipeline input.

    .PARAMETER AppName
        What shows that C:\Program Files\<app> or C:\ProgramData\<app> is a folder
        of this app: one of these names starts with the name of that folder, as a
        whole word. For C:\ProgramData\Contoso, 'Contoso 12' will do, 'ContosoPro'
        will not. Get-MsixCompatibilityReport finds the names in the package.

    .OUTPUTS
        [pscustomobject] one per finding, with Severity, Category, Symptom,
        Recommendation, AppId, Evidence -- the same shape used elsewhere by
        Get-MsixStaticAnalysis / Invoke-MsixInvestigation.

    .EXAMPLE
        # Findings from a log that DebugView saved. For a report of the package that
        # has them too: Get-MsixCompatibilityReport -TraceLogPath
        Get-MsixTraceFailure -Path .\app.log | ConvertFrom-MsixTraceToFinding

    .EXAMPLE
        Get-MsixTraceFailure -Path .\app.log |
            ConvertFrom-MsixTraceToFinding |
            Where-Object Category -eq 'FileRedirectionFixup'

    .EXAMPLE
        # Also a file that the app could not create in C:\ProgramData\Contoso,
        # because that folder is only in the package
        Get-MsixTraceFailure -Path .\app.log | ConvertFrom-MsixTraceToFinding -AppName 'Contoso'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory, ValueFromPipeline)]
        [psobject[]]$Failures,
        [string[]]$AppName
    )
    BEGIN {
        $seen    = @{}
        $out     = [System.Collections.Generic.List[object]]::new()
        $skipped = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $keys    = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    }
    PROCESS {
        foreach ($f in $Failures) {
            if (-not $f) { continue }

            $writes = -not (_MsixTestReadCall -Call "$($f.Function) $($f.Detail)")
            $denied = $f.Result -match 'ACCESS[ _]?DENIED' -or ($writes -and $f.Result -eq 'FAILURE')
            $noPath = $writes -and $f.Result -match 'PATH[ _]?NOT[ _]?FOUND'
            $category, $reason = switch -Regex ($f.Path) {
                '\\(System32|SysWOW64)\\' {
                    # PSF writes a call on many lines, with a Root when the app gave a
                    # name without a folder. Then Windows looks in the current directory.
                    if ($f.Raw -notmatch "`n" -or $f.Raw -match '\sRoot=') {
                        'WorkingDirectory',
                        'App reads files from CWD which defaults to System32; set workingDirectory.'
                    }
                }
                'WindowsApps' {
                    # Not for a file that is not there: apps look for files all the time.
                    if ($writes -and $denied) {
                        'FileRedirectionFixup',
                        'App writes inside Program Files\WindowsApps (read-only).'
                    } elseif ($noPath -and $f.Path -match '\\WindowsApps\\[^\\]+\\(.+\\)[^\\]+$') {
                        # Such as a folder for logs: a package cannot hold an empty one.
                        'FileRedirectionFixup',
                        "App writes in a folder that is not in the package. PSF makes it: FileRedirectionFixup -Base '$(_MsixEscapeSingleQuote $matches[1].Replace('\', '/'))' -Patterns '.*'."
                    } elseif ($f.Result -match 'NOT[ _]?FOUND' -and $f.Raw -match '\sRoot=.*\\WindowsApps\\[^\\]+\\?\s*(\n|$)') {
                        'WorkingDirectory',
                        'App looks for this file in the current directory. PSF makes that the root of the package; set workingDirectory.'
                    }
                }
                '^HK(LM|EY_LOCAL_MACHINE)(\\|$)' {
                    # Not for a key that is not there: apps look for keys all the
                    # time, and PSF does not add one.
                    if (-not $denied) { }
                    elseif ($f.Function -notlike 'Nt*' -or $f.Path -match '^\w+\\SOFTWARE(\\|$)(?!(WOW6432Node\\)?Microsoft(\\|$))' -or
                        $f.Raw -match 'Calling Module=(?!.:\\Windows\\)') {
                        'RegLegacyFixups',
                        'App requests write/full access to HKLM keys.'
                    } else { $null = $keys.Add($f.Path) }
                }
                default { $null, $null }
            }
            if (-not $category -and $f.Function -match '^LoadLibrary' -and $f.Result -ne 'SUCCESS') {
                $category = 'DynamicLibraryFixup'
                $reason   = 'Library could not be loaded; consider DynamicLibraryFixup.'
            }
            $write = if (-not $category) {
                _MsixGetOutsideWrite -Call "$($f.Function) $($f.Detail)" -Path $f.Path -Result $f.Result -AppName $AppName -Skipped $skipped
            }
            if ($write) { $category = 'FileRedirectionFixup'; $reason = $write.Advice }
            if (-not $category) { continue }

            $name   = if ($denied -or $noPath -or $write) { $f.Path } else { ($f.Path -split '[\\/]')[-1] }
            $key    = "$category|$denied|$name"
            if ($seen.ContainsKey($key)) { continue }
            $seen[$key] = $true

            $out.Add([pscustomobject]@{
                Severity       = 'Error'
                Category       = $category
                Symptom        = "$($f.Function) on '$($f.Path)' returned $($f.Result)"
                Recommendation = $reason
                AppId          = $null
                Evidence       = "$($f.Function) [$("$($f.ProcessId):$($f.ThreadId)".TrimEnd(':'))]"
            })
        }
    }
    END {
        _MsixWriteSkippedFolder -Folder $skipped
        if ($keys.Count) {
            Write-MsixLog -Level Info -Message "No finding for denied calls on these keys, as only Windows itself seems to make them: $($keys -join ', ')."
        }
        $out
    }
}


# Backward-compatible plural aliases
Set-Alias Get-MsixTraceFailures Get-MsixTraceFailure
Set-Alias ConvertFrom-MsixTraceToFindings ConvertFrom-MsixTraceToFinding
