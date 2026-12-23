# =============================================================================
# Visual C++ Runtime detection + bundling
# -----------------------------------------------------------------------------
# Many legacy Win32 apps depend on the VC++ redistributable (msvcp140.dll,
# vcruntime140.dll, ucrtbase.dll …). When packaged as MSIX they cannot rely on
# WinSxS-shared copies, and the OS image MAY not have the right runtime.
#
# This module:
#   - Detects which VC runtime DLLs an unpacked MSIX references.
#   - Identifies whether they're already bundled in the package.
#   - Optionally copies the right architecture-matched DLLs in from a source
#     folder (e.g. Microsoft Visual Studio's redist), so the package becomes
#     self-contained.
#
# References:
#   - commercial editors' VC-runtime bundling features
#   - https://learn.microsoft.com/cpp/windows/redistributing-visual-cpp-files
# =============================================================================

# Canonical runtime DLL set: release + debug + older toolsets.
# Release: the DLLs of the Visual C++ 2015-2026 (v14) redistributable that
# Add-MsixVcRuntimeBundle copies in, from the Redist folders
# Microsoft.VC14x.CRT, .MFC, .OpenMP and .CXXAMP. The MFC language DLLs
# (mfc140enu.dll, ...) are loaded at run time, never imported, so they are not
# listed. The bundling source folder must hold every name a package imports:
# a missing one fails the bundle (#153).
$script:ReleaseVcRuntimeDlls = @(
    'msvcp140.dll', 'msvcp140_1.dll', 'msvcp140_2.dll',
    'msvcp140_atomic_wait.dll', 'msvcp140_codecvt_ids.dll',
    'vcruntime140.dll', 'vcruntime140_1.dll', 'vcruntime140_threads.dll',
    'ucrtbase.dll',
    'concrt140.dll', 'vccorlib140.dll',
    'mfc140.dll', 'mfc140u.dll', 'mfcm140.dll', 'mfcm140u.dll',
    'vcomp140.dll', 'vcamp140.dll'
)
# Debug CRT: Visual Studio installs these for developers (debug_nonredist).
# They are NOT redistributable, so they are reported and never bundled.
$script:DebugVcRuntimeDlls = @(
    'msvcp140d.dll', 'msvcp140_1d.dll', 'msvcp140_2d.dll',
    'msvcp140d_atomic_wait.dll', 'msvcp140d_codecvt_ids.dll',
    'vcruntime140d.dll', 'vcruntime140_1d.dll', 'vcruntime140_threadsd.dll',
    'ucrtbased.dll',
    'concrt140d.dll', 'vccorlib140d.dll',
    'mfc140d.dll', 'mfc140ud.dll', 'mfcm140d.dll', 'mfcm140ud.dll',
    'vcomp140d.dll', 'vcamp140d.dll'
)
# Older toolsets that some apps still ship.
$script:LegacyVcRuntimeDlls = @(
    'msvcr120.dll', 'msvcr110.dll', 'msvcr100.dll',
    'msvcp120.dll', 'msvcp110.dll', 'msvcp100.dll',
    'msvcr120_clr0400.dll'
)
$script:KnownVcRuntimeDlls = @($script:ReleaseVcRuntimeDlls) + @($script:DebugVcRuntimeDlls) + @($script:LegacyVcRuntimeDlls)


function Get-MsixVcRuntimeReference {
    <#
    .SYNOPSIS
        Walks the unpacked package and returns:
          - References   the VC runtime DLLs imported by .exe/.dll files
          - Bundled      the VC runtime DLLs that ARE present in the package
          - Missing      References that are NOT present in the package

    .DESCRIPTION
        Static check, nothing is mutated. The package is unpacked into a
        temporary workspace and the import table and delay-import table of
        every PE file (.exe/.dll) are read for known VC runtime DLLs (no
        dumpbin dependency). A file without a readable import table is scanned
        whole for the DLL names instead. The result is reported alongside what
        the package already bundles.

        An import is only satisfied by a bundled DLL of the importer's own
        architecture: an x64 program next to an x86 vcruntime140.dll still
        misses its runtime. A program (.exe) also needs that DLL where Windows
        looks for it: in the program's own folder, or in the package's VFS
        system folder of its architecture (VFS\SystemX64 is System32 for an x64
        program, VFS\SystemX86 is SysWOW64 for an x86 one), where a converter
        puts a captured VC++ redistributable. A helper program in another
        folder than the copy still misses it. A DLL's import counts as
        satisfied by a copy anywhere in the package, since the program that
        loads the DLL is not known.

        Use Add-MsixVcRuntimeBundle to bring the missing DLLs into the
        package.

    .PARAMETER PackagePath
        The .msix file (will be unpacked into a workspace, then cleaned up).

    .PARAMETER WorkspacePath
        An already unpacked copy of the package to scan instead; it is left
        in place.

    .OUTPUTS
        [pscustomobject] with:
          - PackagePath     full path of the analysed file
          - References      hashtable: dll name -> list of importing files
          - Imports         one row per (DLL, importing file): Name, File,
                            Architecture (of the importing file), IsExecutable
          - Bundled         array of pscustomobject (Name, Path, SizeBytes,
                            Architecture) for runtime DLLs already in the package
          - Missing         string[] of runtime DLL names referenced but absent
                            where the importing file looks for them
          - MissingImports  the Imports rows behind Missing
          - MissingDebug    the debug CRT names in Missing (ucrtbased.dll,
                            vcruntime140d.dll, ...): not redistributable, so
                            Add-MsixVcRuntimeBundle reports them instead of
                            bundling them

    .EXAMPLE
        $r = Get-MsixVcRuntimeReference -PackagePath .\app.msix
        $r.Missing
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'vcrt'
    $workspace = $ws.Path
    try {
        $allFiles = Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue
        $bundled  = @($allFiles | Where-Object { $script:KnownVcRuntimeDlls -contains $_.Name.ToLower() } |
                     ForEach-Object {
                         [pscustomobject]@{
                             Name         = $_.Name.ToLower()
                             Path         = $_.FullName.Substring($workspace.Length + 1)
                             SizeBytes    = $_.Length
                             Architecture = (_GetPeArchitecture -Path $_.FullName)
                         }
                     })

        # PE import scan: the import and delay-import directories of every
        # .exe/.dll. The importer's architecture is kept, because a package can
        # hold x86 and x64 programs that each need their own runtime.
        $references = @{}
        $imports    = [System.Collections.Generic.List[object]]::new()
        foreach ($pe in @($allFiles | Where-Object { $_.Extension -in '.exe','.dll' })) {
            $rel  = $pe.FullName.Substring($workspace.Length + 1)
            $arch = $null
            $seen = [System.Collections.Generic.HashSet[string]]::new()
            foreach ($imp in @(_GetPeImports -Path $pe.FullName)) {
                $low = "$imp".ToLowerInvariant()
                if ($script:KnownVcRuntimeDlls -notcontains $low -or -not $seen.Add($low)) { continue }
                if (-not $references.ContainsKey($low)) { $references[$low] = @() }
                $references[$low] += $rel
                if ($null -eq $arch) { $arch = _GetPeArchitecture -Path $pe.FullName }
                $imports.Add([pscustomobject]@{
                    Name         = $low
                    File         = $rel
                    Architecture = $arch
                    IsExecutable = ($pe.Extension -eq '.exe')
                })
            }
        }

        # An import is satisfied when the package already carries that DLL for
        # the importer's architecture where the importer finds it: for a
        # program (.exe) in its own folder or in the VFS system folder of its
        # architecture, for a DLL anywhere in the package (the program that
        # loads it is not known). An unreadable architecture on either side
        # counts as a match, so nothing is reported on a guess.
        # Keys: "name" -> architectures of its copies anywhere in the package,
        # "folder|name" -> architectures of its copies in that folder.
        $bundledArch = @{}
        foreach ($b in $bundled) {
            foreach ($key in @($b.Name, ('{0}|{1}' -f (_MsixVcRuntimeFolderOf $b.Path), $b.Name))) {
                if (-not $bundledArch.ContainsKey($key)) { $bundledArch[$key] = [System.Collections.Generic.List[string]]::new() }
                $bundledArch[$key].Add("$($b.Architecture)")
            }
        }
        $systemFolder = @{ x64 = 'VFS\SystemX64'; x86 = 'VFS\SystemX86' }   # System32 / SysWOW64 inside the package
        $missingImports = @($imports | Where-Object {
            $row  = $_
            $keys = if ($row.IsExecutable) {
                @('{0}|{1}' -f (_MsixVcRuntimeFolderOf $row.File), $row.Name) +
                @($systemFolder[$row.Architecture] | Where-Object { $_ } | ForEach-Object { '{0}|{1}' -f $_, $row.Name })
            } else { @($row.Name) }
            $covered = $false
            foreach ($key in $keys) {
                $have = $bundledArch[$key]
                if ($null -ne $have -and ($have.Contains("$($row.Architecture)") -or $have.Contains('unknown') -or $row.Architecture -eq 'unknown')) { $covered = $true; break }
            }
            -not $covered
        })
        $missing      = @($missingImports | ForEach-Object { $_.Name } | Sort-Object -Unique)
        $missingDebug = @($missing | Where-Object { $script:DebugVcRuntimeDlls -contains $_ })

        $resolved = Get-Item -LiteralPath $PackagePath -ErrorAction SilentlyContinue
        return [pscustomobject]@{
            PackagePath    = $(if ($resolved) { $resolved.FullName } else { $PackagePath })
            References     = $references
            Imports        = $imports.ToArray()
            Bundled        = $bundled
            Missing        = $missing
            MissingImports = $missingImports
            MissingDebug   = $missingDebug
        }
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}


function _GetPeArchitecture {
    param([string]$Path)
    try {
        # Read PE header machine field at the offset stored at 0x3C
        $bytes = [byte[]]::new(2)
        $fs = [System.IO.File]::OpenRead($Path)
        try {
            $fs.Position = 0x3C
            $offBuf      = [byte[]]::new(4)
            $null        = $fs.Read($offBuf, 0, 4)
            $peOffset    = [BitConverter]::ToInt32($offBuf, 0)
            $fs.Position = $peOffset + 4
            $null        = $fs.Read($bytes, 0, 2)
        } finally {
            $fs.Dispose()
        }
        switch ([BitConverter]::ToUInt16($bytes, 0)) {
            0x014C  { 'x86' }
            0x8664  { 'x64' }
            0xAA64  { 'arm64' }
            default { 'unknown' }
        }
    } catch {
        'unknown'
    }
}


function _GetPeImports {
    <#
    Returns the names of the DLLs a PE file imports: every entry of its import
    directory (data directory 1) and its delay-import directory (13).

    Only the headers, the descriptors and the DLL name strings are read, so the
    cost does not grow with the file. This replaced a string scan of the first
    8 MB, which never saw an import table further into the file: Plex's 37 MB
    PlexMediaServer.dll names CONCRT140.dll at 33.3 MB, so concrt140.dll was not
    bundled and Plex stopped at "CONCRT140.dll was not found".

    A file that is not a readable PE (no MZ/PE signature, an unknown optional
    header, a directory that maps outside the file) falls back to a streamed
    scan of the WHOLE file for the known VC runtime names.
    #>
    param([string]$Path)
    try {
        $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::ReadWrite)
    } catch {
        return @()
    }
    try {
        $parsed = $null
        try { $parsed = _MsixReadPeImportTable -Stream $stream } catch { $parsed = $null }
        if ($parsed) { return @($parsed.Names) }
        Write-MsixLog -Level Debug -Message "No readable PE import table in '$Path'; scanning the whole file for VC runtime names."
        return @(_MsixScanStreamForVcRuntimeName -Stream $stream)
    } catch {
        return @()
    } finally {
        $stream.Dispose()
    }
}


function _MsixReadPeImportTable {
    <#
    Parses the PE headers on an open stream and returns @{ Names = <string[]> }
    (import directory first, then delay imports), or $null when the stream does
    not hold a PE file this parser can read. An empty Names array is a valid
    answer: a resource-only DLL imports nothing.
    #>
    param([Parameter(Mandatory)][System.IO.Stream]$Stream)

    $len = $Stream.Length
    if ($len -lt 0x40) { return $null }
    $br = [System.IO.BinaryReader]::new($Stream, [System.Text.Encoding]::ASCII, $true)
    try {
        # DOS header: 'MZ', e_lfanew at 0x3C.
        $Stream.Position = 0
        $dos = $br.ReadBytes(0x40)
        if ($dos.Length -lt 0x40 -or $dos[0] -ne 0x4D -or $dos[1] -ne 0x5A) { return $null }
        $peOff = [long][BitConverter]::ToUInt32($dos, 0x3C)
        if ($peOff -lt 4 -or ($peOff + 24) -gt $len) { return $null }

        # 'PE\0\0' + COFF file header (20 bytes).
        $Stream.Position = $peOff
        $coff = $br.ReadBytes(24)
        if ($coff.Length -lt 24 -or $coff[0] -ne 0x50 -or $coff[1] -ne 0x45 -or $coff[2] -ne 0 -or $coff[3] -ne 0) { return $null }
        $numSections = [int][BitConverter]::ToUInt16($coff, 6)
        $optSize     = [int][BitConverter]::ToUInt16($coff, 20)
        if ($optSize -lt 96) { return $null }

        # Optional header: PE32 (0x10B) or PE32+ (0x20B).
        $opt = $br.ReadBytes($optSize)
        if ($opt.Length -lt $optSize) { return $null }
        $magic = [BitConverter]::ToUInt16($opt, 0)
        if ($magic -eq 0x10B) {
            $imageBase = [uint64][BitConverter]::ToUInt32($opt, 28)
            $rvaCount  = [BitConverter]::ToUInt32($opt, 92)
            $dirOff    = 96
        } elseif ($magic -eq 0x20B) {
            if ($optSize -lt 112) { return $null }
            $imageBase = [BitConverter]::ToUInt64($opt, 24)
            $rvaCount  = [BitConverter]::ToUInt32($opt, 108)
            $dirOff    = 112
        } else {
            return $null
        }

        # Section table (right after the optional header): maps an RVA to its file offset.
        $Stream.Position = $peOff + 24 + $optSize
        $sec = $br.ReadBytes(40 * $numSections)
        if ($sec.Length -lt (40 * $numSections)) { return $null }
        $map = @{
            Va      = [long[]]::new($numSections)
            End     = [long[]]::new($numSections)
            RawSize = [long[]]::new($numSections)
            RawPtr  = [long[]]::new($numSections)
            Headers = [long][BitConverter]::ToUInt32($opt, 60)   # SizeOfHeaders
            Length  = $len
        }
        for ($i = 0; $i -lt $numSections; $i++) {
            $o     = 40 * $i
            $vSize = [long][BitConverter]::ToUInt32($sec, $o + 8)
            $rSize = [long][BitConverter]::ToUInt32($sec, $o + 16)
            $map.Va[$i]      = [long][BitConverter]::ToUInt32($sec, $o + 12)
            $map.End[$i]     = $map.Va[$i] + [math]::Max($vSize, $rSize)
            $map.RawSize[$i] = $rSize
            $map.RawPtr[$i]  = [long][BitConverter]::ToUInt32($sec, $o + 20)
        }

        $names = [System.Collections.Generic.List[string]]::new()
        $directories = @(
            @{ Index = 1;  EntrySize = 20; NameAt = 12 }   # IMAGE_IMPORT_DESCRIPTOR.Name
            @{ Index = 13; EntrySize = 32; NameAt = 4  }   # IMAGE_DELAYLOAD_DESCRIPTOR.DllNameRVA
        )
        foreach ($d in $directories) {
            if ($d.Index -ge $rvaCount -or ($dirOff + 8 * $d.Index + 8) -gt $optSize) { continue }
            $dirRva = [long][BitConverter]::ToUInt32($opt, $dirOff + 8 * $d.Index)
            if ($dirRva -eq 0) { continue }
            $at = (_MsixPeRvaToOffset -Rva $dirRva -Map $map)[0]
            if ($at -lt 0) { return $null }

            # All descriptors in one read; the list ends at the first one without a name.
            $Stream.Position = $at
            $block   = $br.ReadBytes([int][math]::Min([long](4096 * $d.EntrySize), $len - $at))
            $nameRva = [System.Collections.Generic.List[long]]::new()
            for ($o = 0; ($o + $d.EntrySize) -le $block.Length; $o += $d.EntrySize) {
                $rva = [long][BitConverter]::ToUInt32($block, $o + $d.NameAt)
                if ($rva -eq 0) { break }
                if ($d.Index -eq 13 -and -not ([BitConverter]::ToUInt32($block, $o) -band 1)) {
                    # Pre-VC7 delay-load descriptors hold a VA, not an RVA.
                    $rva = $rva - [long]$imageBase
                    if ($rva -le 0) { continue }
                }
                $nameRva.Add($rva)
            }
            if ($nameRva.Count -eq 0) { continue }

            $offsets = [System.Collections.Generic.List[long]]::new()
            $lo = [long]::MaxValue
            $hi = [long]-1
            foreach ($off in (_MsixPeRvaToOffset -Rva $nameRva.ToArray() -Map $map)) {
                if ($off -lt 0) { continue }
                $offsets.Add($off)
                if ($off -lt $lo) { $lo = $off }
                if ($off -gt $hi) { $hi = $off }
            }
            if ($offsets.Count -eq 0) { continue }

            # The names sit together in .rdata/.idata: read them as one block,
            # unless they are scattered, then one short read per name.
            $reads = [System.Collections.Generic.List[object]]::new()
            if (($hi - $lo) -le 1MB) {
                $reads.Add(@{ Base = $lo; Last = $hi; Offsets = $offsets.ToArray() })
            } else {
                foreach ($off in $offsets) { $reads.Add(@{ Base = $off; Last = $off; Offsets = @($off) }) }
            }
            foreach ($rd in $reads) {
                $Stream.Position = $rd.Base
                $raw = $br.ReadBytes([int][math]::Min($rd.Last - $rd.Base + 256, $len - $rd.Base))
                foreach ($off in $rd.Offsets) {
                    $start = [int]($off - $rd.Base)
                    $end   = [array]::IndexOf($raw, [byte]0, $start)
                    if ($end -le $start -or ($end - $start) -gt 255) { continue }
                    $name = [System.Text.Encoding]::ASCII.GetString($raw, $start, $end - $start)
                    if ($name -cmatch '^[\x21-\x7E][\x20-\x7E]*$') { $names.Add($name) }
                }
            }
        }
        return @{ Names = $names.ToArray() }
    } finally {
        $br.Dispose()
    }
}


function _MsixPeRvaToOffset {
    <#
    Maps RVAs to file offsets through a section map built by
    _MsixReadPeImportTable. Returns one offset per RVA, -1 for an RVA with no
    bytes in the file (outside every section, or in a section's
    uninitialised tail).
    #>
    param([long[]]$Rva, [hashtable]$Map)
    $out = [long[]]::new($Rva.Count)
    for ($r = 0; $r -lt $Rva.Count; $r++) {
        $v   = $Rva[$r]
        $off = -1
        for ($s = 0; $s -lt $Map.Va.Count; $s++) {
            if ($v -ge $Map.Va[$s] -and $v -lt $Map.End[$s]) {
                $delta = $v - $Map.Va[$s]
                if ($delta -lt $Map.RawSize[$s]) { $off = $Map.RawPtr[$s] + $delta }
                break
            }
        }
        if ($off -lt 0 -and $v -lt $Map.Headers) { $off = $v }
        if ($off -ge $Map.Length) { $off = -1 }
        $out[$r] = $off
    }
    return ,$out
}


function _MsixScanStreamForVcRuntimeName {
    <#
    Fallback for files without a readable import table: streams the whole file
    in 4 MB blocks (carrying a short overlap so a name split across two blocks
    is still seen) and returns the known VC runtime names found in it.
    #>
    param([Parameter(Mandatory)][System.IO.Stream]$Stream)
    $known  = @($script:KnownVcRuntimeDlls)
    $maxLen = ($known | Measure-Object -Property Length -Maximum).Maximum
    $hits   = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $buf    = [byte[]]::new(4MB)
    $carry  = ''
    $Stream.Position = 0
    while (($n = $Stream.Read($buf, 0, $buf.Length)) -gt 0) {
        $text = $carry + [System.Text.Encoding]::ASCII.GetString($buf, 0, $n)
        # Every name ends in '.dll': find those, then test which names end there.
        $i = $text.IndexOf('.dll', [StringComparison]::OrdinalIgnoreCase)
        while ($i -ge 0) {
            $end   = $i + 4
            $start = [math]::Max(0, $end - $maxLen)
            $tail  = $text.Substring($start, $end - $start)
            foreach ($dll in $known) {
                if ($tail.EndsWith($dll, [StringComparison]::OrdinalIgnoreCase)) { $null = $hits.Add($dll) }
            }
            $i = $text.IndexOf('.dll', $i + 1, [StringComparison]::OrdinalIgnoreCase)
        }
        $keep  = [math]::Min($maxLen - 1, $text.Length)
        $carry = $text.Substring($text.Length - $keep)
    }
    return @($hits)
}


function _MsixVcRuntimeFolderOf {
    # The folder part of a package-relative path: '' for the package root.
    param([string]$Path)
    $p   = "$Path" -replace '/', '\'
    $cut = $p.LastIndexOf('\')
    if ($cut -ge 0) { return $p.Substring(0, $cut) }
    return ''
}


function _MsixReadVcRuntimeDependencies {
    <#
    What the runtime DLLs in a bundling source folder import themselves, read
    from their import tables: "architecture|name" -> the runtime DLL names that
    DLL needs. x64 msvcp140.dll needs vcruntime140_1.dll, concrt140.dll needs
    msvcp140.dll, mfcm140u.dll needs mfc140u.dll: a program that imports only
    the first one still fails without the others on a device without the VC++
    redistributable. Per name and architecture the first file counts, the one
    Add-MsixVcRuntimeBundle copies.
    #>
    param([AllowEmptyCollection()][object[]]$Files)
    $deps = @{}
    foreach ($f in @($Files)) {
        $name = "$($f.Name)".ToLowerInvariant()
        if ($script:KnownVcRuntimeDlls -notcontains $name -or $script:DebugVcRuntimeDlls -contains $name) { continue }
        $key = '{0}|{1}' -f (_GetPeArchitecture -Path $f.FullName), $name
        if ($deps.ContainsKey($key)) { continue }
        $deps[$key] = @(@(_GetPeImports -Path $f.FullName) | ForEach-Object { "$_".ToLowerInvariant() } |
            Where-Object { $_ -ne $name -and $script:KnownVcRuntimeDlls -contains $_ -and $script:DebugVcRuntimeDlls -notcontains $_ } |
            Sort-Object -Unique)
    }
    return $deps
}


function _MsixPlanVcRuntimeCopy {
    <#
    Decides which runtime DLL goes into which folder. Pure apart from reading
    the workspace (does a file exist there, and for which architecture).
    Returns @{ Copies = <Name, Architecture, Folder>[]; Warnings = <string[]> }.

      - The debug CRT is never copied (not redistributable): one warning names
        the DLLs and the files that import them.
      - The importer's own architecture picks the DLL; an unreadable one counts
        as the package architecture (-Architecture).
      - Package architecture: every DLL the programs next to the first
        application executable (-ExecutableFolder) or any DLL of the package
        miss goes next to that executable, as it always did. Every other folder
        with a program (.exe) that misses part of its runtime gets the runtime
        that folder's own files import: Windows looks for a program's DLLs next
        to the program, so a helper program elsewhere (Erlang/OTP's
        lib\os_mon\priv\bin\*.exe) never found the copy next to the first
        executable. What only such a helper imports is not copied next to the
        first executable as well.
      - Another architecture: next to that architecture's importing .exe files,
        or its importing DLLs when no .exe of it imports the runtime. Each of
        those folders gets every DLL that architecture misses.
      - -Dependencies ("architecture|name" -> names, from
        _MsixReadVcRuntimeDependencies) completes every folder's set with what
        those runtime DLLs import themselves (x64 msvcp140.dll needs
        vcruntime140_1.dll, mfcm140u.dll needs mfc140u.dll).
      - A folder never gets a DLL whose name another architecture needs there
        (a file there imports it, directly or through its runtime), holds there
        or is given there: a wrong-architecture DLL next to a program can stop
        it even where the VC++ redistributable is installed. That (architecture,
        folder) pair is skipped as a whole, so no program gets half a runtime.
        Only the package architecture next to the first executable is copied
        anyway, because the main program comes first. Existing files are never
        overwritten. Every skip is a warning that names the files left relying
        on the VC++ redistributable.
      - Only x86 and x64 can be bundled; other importers (arm64) are a warning.
    #>
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Imports,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$MissingImports,
        [Parameter(Mandatory)][ValidateSet('x86','x64')][string]$Architecture,
        [AllowEmptyString()][string]$ExecutableFolder,
        [Parameter(Mandatory)][string]$WorkspacePath,
        [hashtable]$Dependencies = @{}
    )

    if ($null -eq $Dependencies) { $Dependencies = @{} }
    $copies   = [System.Collections.Generic.List[object]]::new()
    $warnings = [System.Collections.Generic.List[string]]::new()
    $listOf = {
        param([string[]]$Files)
        $f = @($Files | Sort-Object -Unique)
        if ($f.Count -le 6) { return ($f -join ', ') }
        return ((@($f[0..5]) -join ', ') + " and $($f.Count - 6) more")
    }
    $normalise = {
        param($Row)
        $file = "$($Row.File)" -replace '/', '\'
        [pscustomobject]@{
            Name         = "$($Row.Name)".ToLowerInvariant()
            File         = $file
            Folder       = (_MsixVcRuntimeFolderOf -Path $file)
            Architecture = $(if ($Row.Architecture -in 'x86', 'x64', 'arm64') { $Row.Architecture } else { $Architecture })
            IsExecutable = [bool]$Row.IsExecutable
        }
    }
    # The runtime a DLL name stands for: the DLL plus what it imports itself,
    # transitively (memoised per architecture and name).
    $chains  = @{}
    $chainOf = {
        param([string]$Name, [string]$Arch)
        $key = "$Arch|$Name"
        if (-not $chains.ContainsKey($key)) {
            $set   = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            $queue = [System.Collections.Generic.Queue[string]]::new()
            $null  = $set.Add($Name)
            $queue.Enqueue($Name)
            while ($queue.Count) {
                foreach ($d in @($Dependencies["$Arch|$($queue.Dequeue())"])) {
                    if ($d -and $script:DebugVcRuntimeDlls -notcontains "$d" -and $set.Add("$d")) { $queue.Enqueue("$d") }
                }
            }
            $chains[$key] = @($set)
        }
        return $chains[$key]
    }
    $all  = @($Imports | ForEach-Object { & $normalise $_ })
    $need = @($MissingImports | ForEach-Object { & $normalise $_ })
    $byFolder = @{}   # folder -> the import rows of the files in it
    foreach ($row in $all) {
        if (-not $byFolder.ContainsKey($row.Folder)) { $byFolder[$row.Folder] = [System.Collections.Generic.List[object]]::new() }
        $byFolder[$row.Folder].Add($row)
    }

    $debug = @($need | Where-Object { $script:DebugVcRuntimeDlls -contains $_.Name })
    if ($debug.Count) {
        $warnings.Add(('Debug VC++ runtime not bundled: {0}. The debug CRT is not redistributable (only a Visual Studio install provides it), so these files cannot load on an end-user device: {1}. The release runtime is bundled for everything else.' -f
            (@($debug | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '), (& $listOf @($debug | ForEach-Object { $_.File }))))
    }
    $need = @($need | Where-Object { $script:DebugVcRuntimeDlls -notcontains $_.Name })

    foreach ($g in @($need | Where-Object { $_.Architecture -notin 'x86', 'x64' } | Group-Object Architecture)) {
        $warnings.Add(('{0} VC runtime not bundled (bundling supports x86 and x64): {1}, imported by {2}.' -f
            $g.Name, (@($g.Group | ForEach-Object { $_.Name } | Sort-Object -Unique) -join ', '), (& $listOf @($g.Group | ForEach-Object { $_.File }))))
    }

    $mainFolder = ("$ExecutableFolder" -replace '/', '\').Trim('\')
    $given = @{}   # "folder|name" -> architecture already planned there
    foreach ($arch in @($Architecture) + @(@('x86', 'x64') | Where-Object { $_ -ne $Architecture })) {
        $mine = @($need | Where-Object { $_.Architecture -eq $arch })
        if ($mine.Count -eq 0) { continue }
        $missingNames = @($mine | ForEach-Object { $_.Name } | Sort-Object -Unique)

        # Where this architecture's runtime goes, and which DLLs each folder gets.
        $targets = [System.Collections.Generic.List[object]]::new()
        if ($arch -eq $Architecture) {
            # The first executable's folder: what its programs and any DLL miss. A
            # DLL only a helper program imports goes next to that helper alone.
            $mainNames = @($mine | Where-Object { -not $_.IsExecutable -or $_.Folder -eq $mainFolder } | ForEach-Object { $_.Name } | Sort-Object -Unique)
            if ($mainNames.Count) { $targets.Add(@{ Folder = $mainFolder; Names = $mainNames }) }
            $helpers = @($mine | Where-Object { $_.IsExecutable -and $_.Folder -ne $mainFolder } | ForEach-Object { $_.Folder } | Sort-Object -Unique)
            foreach ($folder in $helpers) {
                $own = @($byFolder[$folder] | Where-Object { $_.Architecture -eq $arch -and $script:DebugVcRuntimeDlls -notcontains $_.Name } |
                         ForEach-Object { $_.Name } | Sort-Object -Unique)
                $targets.Add(@{ Folder = $folder; Names = $own })
            }
        } else {
            $folders = @($mine | Where-Object { $_.IsExecutable } | ForEach-Object { $_.Folder } | Sort-Object -Unique)
            if ($folders.Count -eq 0) { $folders = @($mine | ForEach-Object { $_.Folder } | Sort-Object -Unique) }
            foreach ($folder in $folders) { $targets.Add(@{ Folder = $folder; Names = $missingNames }) }
        }

        foreach ($target in $targets) {
            $folder  = $target.Folder
            $names   = @(@(foreach ($n in $target.Names) { & $chainOf $n $arch }) | Sort-Object -Unique)
            $here    = if ($byFolder.ContainsKey($folder)) { @($byFolder[$folder]) } else { @() }
            $isMain  = ($arch -eq $Architecture) -and ($folder -eq $mainFolder)
            $shown   = if ($folder) { $folder } else { '(package root)' }
            $place   = [System.Collections.Generic.List[string]]::new()
            $held    = [System.Collections.Generic.List[string]]::new()   # in the package already, other architecture
            $taken   = [System.Collections.Generic.List[string]]::new()   # planned there for the other architecture
            $foreign = [System.Collections.Generic.List[object]]::new()   # other-architecture files there that need it
            foreach ($name in $names) {
                $rel  = if ($folder) { "$folder\$name" } else { $name }
                $path = Join-Path -Path $WorkspacePath -ChildPath $rel
                if (Test-Path -LiteralPath $path) {
                    $there = _GetPeArchitecture -Path $path
                    if ($there -ne $arch) { $held.Add("$name ($there)") }
                    continue
                }
                if ($given.ContainsKey("$folder|$name")) { $taken.Add("$name ($($given["$folder|$name"]))"); continue }
                foreach ($o in @($here | Where-Object { $_.Architecture -ne $arch -and (& $chainOf $_.Name $_.Architecture) -contains $name })) {
                    $foreign.Add([pscustomobject]@{ File = $o.File; Architecture = $o.Architecture; Name = $name })
                }
                $place.Add($name)
            }
            $served = @($mine | Where-Object { $_.Folder -eq $folder } | ForEach-Object { $_.File })
            if (-not $served) { $served = @($mine | ForEach-Object { $_.File }) }

            if (-not $isMain -and ($held.Count -or $taken.Count -or $foreign.Count)) {
                $why = @($held  | ForEach-Object { "the package already has $_ there" }) +
                       @($taken | ForEach-Object { "$_ goes there for other programs" }) +
                       @($foreign | ForEach-Object { "$($_.File) ($($_.Architecture)) needs $($_.Name)" })
                $warnings.Add(('{0} VC runtime not bundled in ''{1}'': a DLL of the wrong architecture there can stop a program from starting ({2}). These {0} files keep relying on the VC++ redistributable: {3}.' -f
                    $arch, $shown, (& $listOf $why), (& $listOf $served)))
                continue
            }
            if ($held.Count) {
                $warnings.Add(('''{0}'' already holds {1}, so the {2} copy is not added there; the {2} programs keep relying on the VC++ redistributable for it.' -f
                    $shown, ($held -join ', '), $arch))
            }
            if ($foreign.Count) {
                $warnings.Add(('''{0}'' gets the {1} VC runtime for the main program, but files of another architecture there need the same DLLs and keep relying on the VC++ redistributable: {2}.' -f
                    $shown, $arch, (& $listOf @($foreign | ForEach-Object { "$($_.File) ($($_.Architecture))" }))))
            }
            foreach ($name in $place) {
                $given["$folder|$name"] = $arch
                $copies.Add([pscustomobject]@{ Name = $name; Architecture = $arch; Folder = $folder })
            }
        }
    }
    return @{ Copies = $copies.ToArray(); Warnings = $warnings.ToArray() }
}


function Add-MsixVcRuntimeBundle {
    <#
    .SYNOPSIS
        Copies VC++ runtime DLLs into an MSIX package so the app no longer
        relies on host-side WinSxS / VCRedist.

    .DESCRIPTION
        Detects the missing VC runtime DLLs (per Get-MsixVcRuntimeReference),
        finds them under -SourceFolder by name and by the architecture of the
        program that imports them, copies them in, repacks, and signs.

        Where each DLL goes:
          - The package architecture (see -Architecture): next to the first
            application executable, and next to every other program (.exe)
            that imports the runtime, with the DLLs the files in that
            program's folder import. Windows looks for a program's DLLs next to
            the program, so a helper program in another folder needs its own
            copy.
          - Another architecture (an x86 package with x64 programs, say): next
            to that architecture's importing programs.
          - With each DLL come the runtime DLLs it imports itself, read from
            -SourceFolder: x64 msvcp140.dll needs vcruntime140_1.dll,
            mfcm140u.dll needs mfc140u.dll.
          - A folder never gets a DLL whose name a program of another
            architecture needs or holds there, except next to the first
            executable, where the main program comes first. Existing files are
            never overwritten. Each such gap is reported as a warning.

        Recognised release DLLs: the Visual C++ 2015-2026 redistributable's
        CRT (msvcp140*, vcruntime140*, concrt140, vccorlib140), MFC (mfc140,
        mfc140u, mfcm140, mfcm140u), OpenMP (vcomp140) and C++ AMP (vcamp140),
        and the C and C++ runtime of Visual C++ 2010, 2012 and 2013
        (msvcr100/msvcp100, msvcr110/msvcp110, msvcr120/msvcp120).

        The debug CRT (ucrtbased.dll, vcruntime140d.dll, msvcp140d.dll, ...)
        is never bundled: it is not redistributable. A warning names those
        DLLs and the files that import them, and the release DLLs are bundled
        as usual. arm64 importers are reported the same way: bundling supports
        x86 and x64.

        A release DLL that -SourceFolder does not have still fails the call
        (issue #153), because a complete redist folder would have fixed it.

    .PARAMETER PackagePath
        The .msix to modify.

    .PARAMETER SourceFolder
        Folder containing release-built VC runtime DLLs, x86 and/or x64 in any
        subfolders (each DLL's architecture is read from its PE header).
        Typically the VS redist directory of one architecture, which holds the
        Microsoft.VC*.CRT, .MFC, .OpenMP and .CXXAMP folders (.MFC only when
        Visual Studio's MFC component is installed):
          %ProgramFiles%\Microsoft Visual Studio\<ver>\<edition>\VC\Redist\MSVC\<ver>\<arch>
        Not the onecore\ or debug_nonredist\ folders. For both architectures,
        use a folder that holds the x86 and x64 copies side by side.
        Programs built with Visual C++ 2010-2013 import msvcr100/msvcp100,
        msvcr110/msvcp110 or msvcr120/msvcp120, which no Visual Studio Redist
        folder holds: add those to the same folder, taken from Microsoft's
        VC++ 2010, 2012 or 2013 redistributable.

    .PARAMETER Architecture
        x86 or x64: the package architecture. Defaults to whichever the
        package's first executable uses. Programs whose own architecture can
        be read get DLLs of their own architecture regardless.

    .PARAMETER Names
        Override the DLL list (default: missing DLLs detected by analysis).
        These are copied for -Architecture next to the first executable.

    .PARAMETER OutputPath
        Where to write the repacked .msix. Defaults to overwriting
        -PackagePath.

    .PARAMETER SkipSigning
        Do not re-sign after repacking. Alias: -NoSign.

    .PARAMETER Pfx
        Path to the signing PFX. Required unless -SkipSigning is set.

    .PARAMETER PfxPassword
        SecureString password for -Pfx.

    .OUTPUTS
        [pscustomobject] with PackagePath, Bundled (the DLL names copied in),
        Architecture (the package architecture), Copied (Name, Architecture,
        Folder per copy) and Warnings (the gaps that bundling cannot close).
        Nothing is returned when no DLLs were copied; the warnings are logged
        either way.

    .EXAMPLE
        Add-MsixVcRuntimeBundle -PackagePath .\app.msix `
            -SourceFolder 'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Redist\MSVC\14.40.33807\x64' `
            -Pfx .\cert.pfx -PfxPassword (Read-Host -AsSecureString)

    .EXAMPLE
        # Bundle a specific DLL only
        Add-MsixVcRuntimeBundle -PackagePath .\app.msix `
            -SourceFolder C:\Redist -Names 'msvcp140.dll' -SkipSigning
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [Parameter(Mandatory)]
        [string]$SourceFolder,
        [ValidateSet('x86','x64','auto')]
        [string]$Architecture = 'auto',
        [string[]]$Names,
        [string]$OutputPath,
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword,
        [string]$UnsignedOutputPath
    )

    if (-not (Test-Path -LiteralPath $SourceFolder)) {
        throw "VC runtime source folder not found: $SourceFolder"
    }

    $toolsRoot = Get-MsixToolsRoot
    $fileinfo  = Get-Item -LiteralPath $PackagePath
    $workspace = New-MsixWorkspace -PackageName $fileinfo.BaseName

    try {
        $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('unpack', '/p', $fileinfo.FullName, '/d', $workspace, '/o')
        Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx unpack'

        $null = Test-MsixManifest -Path "$workspace\AppxManifest.xml"
        [xml]$manifest = Get-MsixManifest -Path "$workspace\AppxManifest.xml"
        $apps          = @(Get-MsixManifestApplication $manifest)

        # Determine architecture if auto.
        # Do NOT silently fall back to x86 (issue #153): an unreadable PE header
        # or a genuine arm64 binary both used to be coerced to 'x86' while the log
        # claimed the value was "auto-detected", so x86 runtime DLLs were bundled
        # into an x64 or arm64 package and the app failed at launch. Fail with an
        # actionable message instead and let the caller pass -Architecture.
        if ($Architecture -eq 'auto') {
            if (-not $apps -or -not $apps[0]) {
                throw 'Cannot auto-detect architecture: the manifest declares no Application. Pass -Architecture explicitly.'
            }
            $sample = Join-Path -Path $workspace -ChildPath $apps[0].GetAttribute('Executable')
            if (-not (Test-Path -LiteralPath $sample)) {
                throw "Cannot auto-detect architecture: the application executable '$sample' is not in the package. Pass -Architecture explicitly."
            }
            $detected = _GetPeArchitecture -Path $sample
            if ($detected -notin 'x86', 'x64') {
                throw "Cannot auto-detect a supported architecture from '$sample' (read: '$detected'). VC runtime bundling supports x86 and x64; pass -Architecture explicitly if you know which applies."
            }
            $Architecture = $detected
            Write-MsixLog -Level Info -Message "Architecture auto-detected: $Architecture"
        }

        # Resolve the DLLs to copy, and the folder each one goes to.
        $exeRel   = if ($apps -and $apps[0]) { "$($apps[0].Executable)" -replace '/', '\' } else { '' }
        $exeDir   = if ($exeRel.Contains('\')) { $exeRel.Substring(0, $exeRel.LastIndexOf('\')) } else { '' }
        $warnings = [System.Collections.Generic.List[string]]::new()
        $sourceDlls = @(Get-ChildItem -LiteralPath $SourceFolder -Recurse -File -ErrorAction SilentlyContinue)
        if ($Names) {
            # An explicit list: those DLLs, for -Architecture, next to the first executable.
            $debugNames = @($Names | Where-Object { $script:DebugVcRuntimeDlls -contains "$_".ToLowerInvariant() })
            if ($debugNames.Count) {
                $warnings.Add("Debug VC++ runtime not bundled: $($debugNames -join ', '). The debug CRT is not redistributable.")
            }
            $plan = @($Names | Where-Object { $debugNames -notcontains $_ } | ForEach-Object {
                [pscustomobject]@{ Name = "$_".ToLowerInvariant(); Architecture = $Architecture; Folder = $exeDir }
            })
        } else {
            # Reuse this workspace: a second unpack of a 200 MB package costs minutes.
            $analysis = Get-MsixVcRuntimeReference -PackagePath $fileinfo.FullName -WorkspacePath $workspace
            if (-not $analysis.Missing) {
                Write-MsixLog -Level Info -Message 'No missing VC runtime DLLs detected; nothing to bundle.'
                _MsixCopyUnchangedPackage -PackagePath $fileinfo.FullName -OutputPath $OutputPath -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword
                return
            }
            # What the runtime DLLs in -SourceFolder import themselves: a folder
            # gets the whole chain (x64 msvcp140.dll brings vcruntime140_1.dll).
            $dependencies = _MsixReadVcRuntimeDependencies -Files $sourceDlls
            $decision = _MsixPlanVcRuntimeCopy -Imports $analysis.Imports -MissingImports $analysis.MissingImports `
                            -Architecture $Architecture -ExecutableFolder $exeDir -WorkspacePath $workspace `
                            -Dependencies $dependencies
            $plan = @($decision.Copies)
            foreach ($w in $decision.Warnings) { $warnings.Add($w) }
        }
        foreach ($w in $warnings) { Write-MsixLog -Level Warning -Message $w }
        if ($plan.Count -eq 0) {
            Write-MsixLog -Level Info -Message 'No redistributable VC runtime DLL to bundle; the package is left unchanged.'
            _MsixCopyUnchangedPackage -PackagePath $fileinfo.FullName -OutputPath $OutputPath -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword
            return
        }
        Write-MsixLog -Level Info -Message ('Will bundle missing DLLs: ' + (@($plan | ForEach-Object { "$($_.Name) ($($_.Architecture))" } | Sort-Object -Unique) -join ', '))

        # Locate each DLL under SourceFolder by name and architecture.
        $found   = @{}
        $copied  = [System.Collections.Generic.List[object]]::new()
        $missing = [System.Collections.Generic.List[string]]::new()
        foreach ($c in $plan) {
            $key = "$($c.Name)|$($c.Architecture)"
            if (-not $found.ContainsKey($key)) {
                $found[$key] = $sourceDlls | Where-Object {
                    $_.Name -eq $c.Name -and (_GetPeArchitecture -Path $_.FullName) -eq $c.Architecture
                } | Select-Object -First 1
                if (-not $found[$key]) {
                    Write-MsixLog -Level Warning -Message "$($c.Name) not found under $SourceFolder for $($c.Architecture)"
                    $missing.Add("$($c.Name) ($($c.Architecture))")
                }
            }
            $hit = $found[$key]
            if (-not $hit) { continue }
            $destDir = if ($c.Folder) { Join-Path -Path $workspace -ChildPath $c.Folder } else { $workspace }
            if ($PSCmdlet.ShouldProcess($destDir, "Copy $($c.Name) ($($c.Architecture))")) {
                Copy-Item -LiteralPath $hit.FullName -Destination $destDir -Force
                $copied.Add($c)
            }
        }

        if ($copied.Count -eq 0) {
            Write-MsixLog -Level Warning -Message 'No VC runtime DLLs were copied; aborting.'
            return
        }
        # A PARTIAL bundle must not pack as success (issue #153). The abort above
        # only caught total failure, so 2-of-3 DLLs produced a signed package
        # still missing a runtime DLL, exit code 0, and an app that fails at
        # launch on the end-user's machine - the exact failure this cmdlet exists
        # to prevent. Pass the ones you do have via -Names to proceed knowingly.
        # This only covers what a complete -SourceFolder would have fixed. The
        # gaps no source folder can close (the debug CRT, arm64 importers, a
        # folder both architectures need) are warnings instead: throwing there
        # made the caller drop the WHOLE bundle, so the main program lost its
        # runtime as well (issue: Erlang/OTP's debug emulator).
        if ($missing.Count -gt 0) {
            $wanted = @($plan | ForEach-Object { "$($_.Name)|$($_.Architecture)" } | Sort-Object -Unique).Count
            throw "Only $($wanted - $missing.Count) of $wanted VC runtime DLL(s) were found under '$SourceFolder'. Missing: $($missing -join ', '). Packing now would ship a package that still fails at launch. Point -SourceFolder at a complete redist folder, or pass -Names with just the DLLs you intend to bundle."
        }

        # ── Atomic repack (issue #145) ────────────────────────────────────
        # This used to pack straight over $target and then sign in place, so a
        # signing failure - expired cert, wrong password, timestamp server down -
        # left the operator holding an UNSIGNED repack where their signed package
        # had been, with no recovery path. Build to scratch, sign, then move.
        $target  = if ($OutputPath) { $OutputPath } else { $fileinfo.FullName }
        $scratch = Join-Path -Path $env:TEMP -ChildPath ("msix-vcruntime-{0}{1}" -f ([guid]::NewGuid().ToString('N').Substring(0,8)), ([IO.Path]::GetExtension($target)))
        $packOk  = $false
        try {
            $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('pack', '/p', $scratch, '/d', $workspace, '/o')
            Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx pack'
            $packOk = $true
            if (-not $SkipSigning) {
                _MsixSignPackage -PackagePath $scratch -Pfx $Pfx -PfxPassword $PfxPassword
            }
            Move-Item -LiteralPath $scratch -Destination $target -Force
        } catch {
            if ($packOk -and $UnsignedOutputPath) { _MsixPreserveUnsigned -Scratch $scratch -Destination $UnsignedOutputPath }
            throw
        } finally {
            _MsixRemoveScratch -Path $scratch
        }

        foreach ($g in @($copied | Group-Object Folder)) {
            $shown = if ($g.Name) { $g.Name } else { '(package root)' }
            Write-MsixLog -Level Info -Message ("Bundled into '{0}': {1}" -f $shown, (@($g.Group | ForEach-Object { "$($_.Name) ($($_.Architecture))" }) -join ', '))
        }
        return [pscustomobject]@{
            PackagePath  = $target
            Bundled      = @($copied | ForEach-Object { $_.Name } | Sort-Object -Unique)
            Architecture = $Architecture
            Copied       = $copied.ToArray()
            Warnings     = $warnings.ToArray()
        }

    } finally {
        _MsixRemoveScratch -Path $workspace
    }
}



# Backward-compatible plural aliases
Set-Alias Get-MsixVcRuntimeReferences Get-MsixVcRuntimeReference
