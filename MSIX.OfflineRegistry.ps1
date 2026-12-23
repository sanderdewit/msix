# =============================================================================
# MSIX Offline Registry — offreg.dll wrapper
# -----------------------------------------------------------------------------
# Parses Registry.dat hive files (from inside an MSIX package) without
# requiring elevation. reg.exe load / RegLoadKey demand SeBackupPrivilege +
# SeRestorePrivilege (admins only); offreg.dll's OR* APIs parse the hive
# directly from disk and never mount it into the live registry, so any user
# can call them.
#
# offreg.dll ships in C:\Windows\System32 on Windows 10/11 by default.
#
# On Windows 10/11 (10.0.26100 confirmed) the named exports are:
#   ORCloseHive, ORCloseKey, ORCreateHive, ORCreateHiveEx, ORCreateKey,
#   ORDeleteKey, ORDeleteValue, OREnumKey, OREnumValue, ORFlushHive,
#   OROpenHiveByHandle, OROpenKey, ORQueryInfoKey(Ex|ValueEx),
#   ORRenameKey, ORSaveHive(Ex|ToHandle), ORSetKeySecurity, ORSetValue,
#   ORSetVirtualFlags
#
# There is intentionally no ORLoadHive / OROpenHive (those existed in older
# SDKs); callers must open the file themselves via CreateFile and pass the
# HANDLE to OROpenHiveByHandle. This module wraps that for you.
#
# Reference: https://learn.microsoft.com/windows/win32/devnotes/offline-registry-library
# =============================================================================

if (-not ([System.Management.Automation.PSTypeName]'MsixOffReg').Type) {
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

public static class MsixOffReg {
    // Win32 constants
    public const uint GENERIC_READ      = 0x80000000;
    public const uint GENERIC_WRITE     = 0x40000000;
    public const uint FILE_SHARE_READ   = 0x00000001;
    public const uint OPEN_EXISTING     = 3;

    // OR error codes (subset)
    public const int ERROR_SUCCESS        = 0;
    public const int ERROR_FILE_NOT_FOUND = 2;
    public const int ERROR_MORE_DATA      = 234;
    public const int ERROR_NO_MORE_ITEMS  = 259;

    // REG_* value types
    public const uint REG_NONE      = 0;
    public const uint REG_SZ        = 1;
    public const uint REG_EXPAND_SZ = 2;
    public const uint REG_BINARY    = 3;
    public const uint REG_DWORD     = 4;
    public const uint REG_MULTI_SZ  = 7;
    public const uint REG_QWORD     = 11;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern SafeFileHandle CreateFileW(
        string lpFileName,
        uint   dwDesiredAccess,
        uint   dwShareMode,
        IntPtr lpSecurityAttributes,
        uint   dwCreationDisposition,
        uint   dwFlagsAndAttributes,
        IntPtr hTemplateFile);

    // Used to probe whether offreg.dll can be resolved at all (it is ABSENT from
    // Windows Server Core containers) and to pre-load a module-bundled copy.
    // Returns NULL on failure instead of throwing, so availability can be tested
    // without triggering a DllNotFoundException from a lazy-bound OR* P/Invoke.
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern IntPtr LoadLibraryW(string lpFileName);

    [DllImport("offreg.dll", ExactSpelling = true, SetLastError = true)]
    public static extern int OROpenHiveByHandle(
        SafeFileHandle FileHandle,
        out IntPtr     phkResult);

    [DllImport("offreg.dll", ExactSpelling = true)]
    public static extern int ORCloseHive(IntPtr Handle);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int OROpenKey(
        IntPtr     Handle,
        string     lpSubKey,
        out IntPtr phkResult);

    [DllImport("offreg.dll", ExactSpelling = true)]
    public static extern int ORCloseKey(IntPtr Handle);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int OREnumKey(
        IntPtr        Handle,
        uint          dwIndex,
        StringBuilder lpName,
        ref uint      lpcName,
        IntPtr        lpClass,
        IntPtr        lpcClass,
        IntPtr        lpftLastWriteTime);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int ORGetValue(
        IntPtr     Handle,
        string     lpSubKey,
        string     lpValue,
        out uint   pdwType,
        byte[]     pvData,
        ref uint   pcbData);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int OREnumValue(
        IntPtr        Handle,
        uint          dwIndex,
        StringBuilder lpValueName,
        ref uint      lpcValueName,
        out uint      lpType,
        byte[]        lpData,
        ref uint      lpcbData);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int ORDeleteKey(IntPtr Handle, string lpSubKey);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int ORSaveHive(
        IntPtr Handle,
        string lpHivePath,
        uint   dwOsMajorVersion,
        uint   dwOsMinorVersion);

    // --- Hive / key creation (used by tests and Remove-MsixUninstallerArtifact)
    [DllImport("offreg.dll", ExactSpelling = true)]
    public static extern int ORCreateHive(out IntPtr phkResult);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int ORCreateKey(
        IntPtr     Handle,
        string     lpSubKey,
        string     lpClass,
        uint       dwOptions,
        IntPtr     pSecurityDescriptor,
        out IntPtr phkResult,
        out uint   pdwDisposition);

    [DllImport("offreg.dll", CharSet = CharSet.Unicode, ExactSpelling = true)]
    public static extern int ORSetValue(
        IntPtr   Handle,
        string   lpValueName,
        uint     dwType,
        byte[]   lpData,
        uint     cbData);
}
"@
}

$script:MsixOffregAvailable = $null
function _MsixTestOffregAvailable {
    <#
    .SYNOPSIS
        Returns $true if offreg.dll (the Offline Registry API) can be loaded in
        this process; $false otherwise. Memoized for the session.

    .DESCRIPTION
        offreg.dll ships in C:\Windows\System32 on client Windows 10/11 but is
        NOT present in Windows Server Core containers. Every offline-hive scanner
        (ShellExt/ShellVerb, services, preview/property/thumbnail handlers,
        uninstall keys, run keys, COM servers) P/Invokes offreg.dll; when it is
        missing those calls throw DllNotFoundException, which the heuristic
        aggregator otherwise swallows at Debug level — silently dropping shell
        extensions and the AddLegacyContextMenu autofix. Callers use this to
        surface an honest warning instead of a silent no-op.

        If the module ships a bundled copy (native\offreg.dll, e.g. to make it
        self-sufficient inside Server Core containers) it is pre-loaded by full
        path so the subsequent unqualified [DllImport("offreg.dll")] binds to it.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if ($null -ne $script:MsixOffregAvailable) { return $script:MsixOffregAvailable }

    # Pre-load a module-bundled copy if one is shipped alongside the module, so
    # the module works on hosts that lack offreg.dll in the DLL search path.
    # Guarded: LoadLibraryW is a newer method on MsixOffReg, and an OLDER type
    # may be cached in the session (a .NET type can't be redefined once loaded),
    # so the call itself may not exist — swallow that.
    $bundled = Join-Path $PSScriptRoot 'native\offreg.dll'
    if (Test-Path -LiteralPath $bundled) {
        try { [void][MsixOffReg]::LoadLibraryW($bundled) }
        catch { Write-MsixLog -Level Debug -Message "Bundled offreg.dll at '$bundled' could not be pre-loaded: $($_.Exception.Message)" }
    }

    # Probe by exercising ORCreateHive (create + close an in-memory hive) rather
    # than LoadLibraryW. ORCreateHive is an OR* import that has existed since the
    # first version of this wrapper, so this:
    #   1. tests the EXACT P/Invoke binding the scanners rely on, and
    #   2. still works when an OLDER MsixOffReg type (lacking newer methods like
    #      LoadLibraryW) is already cached in the session — the failure mode that
    #      made a Win11 host with offreg.dll present wrongly report it missing.
    # A missing DLL surfaces as DllNotFoundException on first bind; any other
    # error means offreg.dll DID bind, so treat that as available.
    $script:MsixOffregAvailable = $false
    try {
        $hive = [IntPtr]::Zero
        $null = [MsixOffReg]::ORCreateHive([ref]$hive)
        $script:MsixOffregAvailable = $true
        if ($hive -ne [IntPtr]::Zero) { [void][MsixOffReg]::ORCloseHive($hive) }
    } catch {
        $ex = $_.Exception
        while ($ex.InnerException) { $ex = $ex.InnerException }
        if ($ex -is [System.DllNotFoundException]) {
            $script:MsixOffregAvailable = $false
        } else {
            # offreg.dll bound but the call failed for another reason; the API is
            # present, which is all this probe needs to establish.
            $script:MsixOffregAvailable = $true
            Write-MsixLog -Level Debug -Message "offreg.dll probe (ORCreateHive) bound but errored: $($ex.Message)"
        }
    }
    if (-not $script:MsixOffregAvailable) {
        Write-MsixLog -Level Warning -Message 'offreg.dll (Offline Registry API) is not available on this host; package Registry.dat cannot be parsed. Shell extensions/context menus, services and other registry-derived findings will NOT be detected. On Windows Server Core, provision offreg.dll into System32.'
    }
    return $script:MsixOffregAvailable
}

function _MsixAssertValidHiveFile {
    <#
    .SYNOPSIS
        Validates that a file is a plausible registry hive before it is handed
        to native offreg.dll for parsing.

    .DESCRIPTION
        Registry.dat comes from inside an untrusted MSIX, and offreg.dll parses
        the binary structure in native code. This is defence-in-depth: reject
        anything that is not a registry hive (missing the 'regf' signature) or
        that exceeds a sane size cap, with a clear error, rather than passing
        arbitrary bytes to the native parser.

    .PARAMETER Path
        Absolute path to the candidate hive file.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Path)

    $fileInfo = Get-Item -LiteralPath $Path -ErrorAction Stop
    $maxSize  = 512MB
    if ($fileInfo.Length -gt $maxSize) {
        throw "Offline hive '$Path' is too large to process safely ($([math]::Round($fileInfo.Length / 1MB, 1)) MB; limit $([int]($maxSize / 1MB)) MB)."
    }
    if ($fileInfo.Length -lt 4) {
        throw "Offline hive '$Path' is too small to be a valid registry hive ($($fileInfo.Length) bytes)."
    }

    $magic  = [byte[]]::new(4)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $null = $stream.Read($magic, 0, 4)
    } finally {
        $stream.Dispose()
    }
    # Registry hive files begin with the ASCII signature 'regf' (0x72 65 67 66).
    if ($magic[0] -ne 0x72 -or $magic[1] -ne 0x65 -or $magic[2] -ne 0x67 -or $magic[3] -ne 0x66) {
        throw "Offline hive '$Path' is not a valid registry hive (missing 'regf' signature)."
    }
}

function _MsixOpenOfflineHive {
    <#
    .SYNOPSIS
        Loads a registry hive file (Registry.dat from an MSIX, etc.) via
        offreg.dll and returns the hive root key handle.

    .DESCRIPTION
        Opens the file with CreateFile (GENERIC_READ, share-read, OPEN_EXISTING)
        and passes the HANDLE to OROpenHiveByHandle. Returns the hive root key
        as an [IntPtr]. Throws on failure.

        IMPORTANT: the caller MUST call _MsixCloseOfflineHive on the returned
        handle to release the in-memory hive — the easiest way is to use the
        _MsixWithOfflineHive scriptblock wrapper.

    .PARAMETER Path
        Absolute path to the hive file.

    .OUTPUTS
        [IntPtr] hive root key handle.
    #>
    [CmdletBinding()]
    [OutputType([IntPtr])]
    param([Parameter(Mandatory)][string]$Path)

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Offline hive not found: $Path"
    }
    # SECURITY: validate the file is a plausible 'regf' hive within a sane size
    # cap before offreg.dll parses it (the file comes from an untrusted package).
    _MsixAssertValidHiveFile -Path $Path
    $fh = [MsixOffReg]::CreateFileW(
        $Path,
        [MsixOffReg]::GENERIC_READ,
        [MsixOffReg]::FILE_SHARE_READ,
        [IntPtr]::Zero,
        [MsixOffReg]::OPEN_EXISTING,
        0,
        [IntPtr]::Zero)
    if ($fh.IsInvalid) {
        $code = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "CreateFile failed for '$Path' (Win32 error $code)"
    }
    try {
        $hive = [IntPtr]::Zero
        $rc = [MsixOffReg]::OROpenHiveByHandle($fh, [ref]$hive)
        if ($rc -ne 0) {
            throw "OROpenHiveByHandle failed (error $rc) for '$Path'"
        }
        return $hive
    } finally {
        $fh.Close()
    }
}

function _MsixCloseOfflineHive {
    [CmdletBinding()]
    param([IntPtr]$Hive)
    if ($Hive -ne [IntPtr]::Zero) {
        $null = [MsixOffReg]::ORCloseHive($Hive)
    }
}

function _MsixWithOfflineHive {
    <#
    .SYNOPSIS
        Opens an offline hive, runs a scriptblock with the root handle, and
        guarantees the hive is unloaded in a finally.

    .DESCRIPTION
        The safe alternative to pairing _MsixOpenOfflineHive /
        _MsixCloseOfflineHive by hand: the hive is always released even if the
        scriptblock throws. The scriptblock receives the hive root handle
        ([IntPtr]) as its only argument; its output is returned to the caller.

    .PARAMETER Path
        Absolute path to the hive file.

    .PARAMETER ScriptBlock
        Receives the hive root handle and returns whatever the caller needs.

    .EXAMPLE
        $names = _MsixWithOfflineHive -Path $datPath -ScriptBlock {
            param($hive) _MsixOfflineEnumSubKeys -Key $hive
        }
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][scriptblock]$ScriptBlock
    )
    $hive = _MsixOpenOfflineHive -Path $Path
    try {
        & $ScriptBlock $hive
    } finally {
        _MsixCloseOfflineHive -Hive $hive
    }
}

function _MsixOfflineOpenKey {
    <#
    .SYNOPSIS
        Opens a subkey under the given hive/key handle.
        Returns the new key handle, or [IntPtr]::Zero if the key does not exist.
        Caller is responsible for closing the returned handle via
        _MsixOfflineCloseKey.
    #>
    [CmdletBinding()]
    [OutputType([IntPtr])]
    param(
        [Parameter(Mandatory)][IntPtr]$Parent,
        [Parameter(Mandatory)][string]$SubKey
    )
    if ($Parent -eq [IntPtr]::Zero) { return [IntPtr]::Zero }
    $key = [IntPtr]::Zero
    $rc = [MsixOffReg]::OROpenKey($Parent, $SubKey, [ref]$key)
    if ($rc -ne 0) { return [IntPtr]::Zero }
    return $key
}

function _MsixOfflineCloseKey {
    [CmdletBinding()]
    param([IntPtr]$Key)
    if ($Key -ne [IntPtr]::Zero) {
        $null = [MsixOffReg]::ORCloseKey($Key)
    }
}

function _MsixOfflineEnumSubKeys {
    <#
    .SYNOPSIS
        Returns the names (string[]) of all subkeys under the given key handle.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][IntPtr]$Key)

    if ($Key -eq [IntPtr]::Zero) { return [string[]]@() }
    $names = [System.Collections.Generic.List[string]]::new()
    $i = [uint32]0
    while ($true) {
        $sb = [System.Text.StringBuilder]::new(512)
        $cName = [uint32]512
        $rc = [MsixOffReg]::OREnumKey($Key, $i, $sb, [ref]$cName, [IntPtr]::Zero, [IntPtr]::Zero, [IntPtr]::Zero)
        if ($rc -ne 0) { break }
        $names.Add($sb.ToString())
        $i++
    }
    return [string[]]$names.ToArray()
}

function _MsixOfflineEnumValueNames {
    <#
    .SYNOPSIS
        Returns the names (string[]) of all values directly on the given key
        handle. The default (unnamed) value comes back as an empty string.
    #>
    [CmdletBinding()]
    [OutputType([string[]])]
    param([Parameter(Mandatory)][IntPtr]$Key)

    if ($Key -eq [IntPtr]::Zero) { return [string[]]@() }
    $names = [System.Collections.Generic.List[string]]::new()
    $i = [uint32]0
    while ($true) {
        $sb     = [System.Text.StringBuilder]::new(16383)   # max value-name length
        $cName  = [uint32]16383
        $type   = [uint32]0
        $cbData = [uint32]0
        # Probe with a null data buffer to learn the data size. A value that has
        # data returns ERROR_MORE_DATA (234) and does NOT reliably populate the
        # name buffer in that case, so re-call with a real data buffer to read
        # the name. Enumeration ends with ERROR_NO_MORE_ITEMS (259) -> break.
        $rc = [MsixOffReg]::OREnumValue($Key, $i, $sb, [ref]$cName, [ref]$type, $null, [ref]$cbData)
        if ($rc -ne 0 -and $rc -ne 234) { break }
        if ($rc -eq 234) {
            $sb      = [System.Text.StringBuilder]::new(16383)
            $cName   = [uint32]16383
            $dataBuf = [byte[]]::new([int]$cbData)
            $rc = [MsixOffReg]::OREnumValue($Key, $i, $sb, [ref]$cName, [ref]$type, $dataBuf, [ref]$cbData)
            if ($rc -ne 0) { break }
        }
        $names.Add($sb.ToString())
        $i++
    }
    return [string[]]$names.ToArray()
}

function _MsixOfflineGetValue {
    <#
    .SYNOPSIS
        Reads a named value from the given subkey (relative to the hive root or
        an open key handle). Pass an empty -Name to read the default value.
        Decodes REG_SZ / REG_EXPAND_SZ to [string], REG_DWORD to [int],
        REG_QWORD to [long], REG_MULTI_SZ to [string[]]; everything else
        returns raw [byte[]]. Returns $null if the value does not exist.

    .PARAMETER Parent
        Either the hive root handle (for -SubKey-relative lookups) or an open
        key handle (use -SubKey '' to read values directly on that key).

    .PARAMETER SubKey
        Subkey path relative to -Parent. Use '' to read on -Parent directly.

    .PARAMETER Name
        Value name. Use '' (default) to read the default (unnamed) value.
    #>
    [CmdletBinding()]
    [OutputType([string], [int], [long], [byte[]], [string[]])]
    param(
        [Parameter(Mandatory)][IntPtr]$Parent,
        [Parameter(Mandatory)][AllowEmptyString()][string]$SubKey,
        [AllowEmptyString()][string]$Name = ''
    )
    if ($Parent -eq [IntPtr]::Zero) { return $null }
    $type = [uint32]0
    $size = [uint32]0
    # ORGetValue signature requires a non-null subkey string; '' is acceptable.
    $rc = [MsixOffReg]::ORGetValue($Parent, $SubKey, $Name, [ref]$type, $null, [ref]$size)
    if ($rc -ne 0 -and $rc -ne 234) { return $null }
    if ($size -eq 0) {
        # Zero-length value: still emit appropriate empty result by type.
        switch ($type) {
            1 { return '' }
            2 { return '' }
            7 { return [string[]]@() }
            default { return $null }
        }
    }
    $buf = [byte[]]::new($size)
    $rc = [MsixOffReg]::ORGetValue($Parent, $SubKey, $Name, [ref]$type, $buf, [ref]$size)
    if ($rc -ne 0) { return $null }

    switch ($type) {
        1 {  # REG_SZ
            return [System.Text.Encoding]::Unicode.GetString($buf, 0, [int]$size).TrimEnd("`0")
        }
        2 {  # REG_EXPAND_SZ — return raw, callers can ExpandEnvironmentStrings if needed
            return [System.Text.Encoding]::Unicode.GetString($buf, 0, [int]$size).TrimEnd("`0")
        }
        4 {  # REG_DWORD
            if ($size -lt 4) { return $null }
            return [BitConverter]::ToInt32($buf, 0)
        }
        7 {  # REG_MULTI_SZ
            $s = [System.Text.Encoding]::Unicode.GetString($buf, 0, [int]$size)
            return [string[]]@($s -split "`0" | Where-Object { $_ })
        }
        11 { # REG_QWORD
            if ($size -lt 8) { return $null }
            return [BitConverter]::ToInt64($buf, 0)
        }
        default { return $buf }
    }
}

function _MsixOfflineDeleteKey {
    <#
    .SYNOPSIS
        Deletes a subkey under the given parent handle. Wraps ORDeleteKey,
        which per MSDN is NOT recursive: it returns an error if the subkey
        still has children. For uninstall-style entries that ship with
        component subkeys (e.g. Uninstall\Notepad++\Components), call
        _MsixOfflineDeleteKeyRecursive instead.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][IntPtr]$Parent,
        [Parameter(Mandatory)][string]$SubKey
    )
    if ($Parent -eq [IntPtr]::Zero) { return $false }
    $rc = [MsixOffReg]::ORDeleteKey($Parent, $SubKey)
    return ($rc -eq 0)
}

function _MsixOfflineDeleteKeyRecursive {
    <#
    .SYNOPSIS
        Deletes a subkey and ALL of its descendants under the given parent
        handle, working bottom-up because ORDeleteKey itself is NOT recursive.

    .DESCRIPTION
        Per MSDN "The subkey to be deleted must not have any subkeys" — so
        we open the target, enumerate children, recurse into each child,
        close the target, then issue ORDeleteKey on the now-empty subtree.

        Returns $true when the SubKey ends up deleted (or was already gone).
        Returns $false on any failure mid-walk so the caller knows the hive
        is now in a partial state and should not be persisted.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][IntPtr]$Parent,
        [Parameter(Mandatory)][string]$SubKey
    )
    if ($Parent -eq [IntPtr]::Zero) { return $false }

    # Open the target so we can walk it. If it doesn't exist treat as success
    # (idempotent — the caller asked us to delete something that's not there).
    $target = _MsixOfflineOpenKey -Parent $Parent -SubKey $SubKey
    if ($target -eq [IntPtr]::Zero) { return $true }

    try {
        $children = _MsixOfflineEnumSubKeys -Key $target
    } finally {
        _MsixOfflineCloseKey -Key $target
    }

    # Recurse into children first (depth-first), then delete the now-empty
    # parent. SubKey paths are joined with '\' which is the AppX/Reg convention.
    foreach ($child in $children) {
        if (-not (_MsixOfflineDeleteKeyRecursive -Parent $Parent -SubKey "$SubKey\$child")) {
            return $false
        }
    }
    return (_MsixOfflineDeleteKey -Parent $Parent -SubKey $SubKey)
}

function _MsixCreateOfflineHive {
    <#
    .SYNOPSIS
        Creates a new in-memory empty hive via ORCreateHive. Returns the hive
        root handle. Caller must release with _MsixCloseOfflineHive.
    #>
    [CmdletBinding()]
    [OutputType([IntPtr])]
    param()
    $hive = [IntPtr]::Zero
    $rc = [MsixOffReg]::ORCreateHive([ref]$hive)
    if ($rc -ne 0) { throw "ORCreateHive failed (error $rc)" }
    return $hive
}

function _MsixOfflineCreateKey {
    <#
    .SYNOPSIS
        Creates a subkey under the given parent. Returns the new key handle.
    #>
    [CmdletBinding()]
    [OutputType([IntPtr])]
    param(
        [Parameter(Mandatory)][IntPtr]$Parent,
        [Parameter(Mandatory)][string]$SubKey
    )
    $key = [IntPtr]::Zero
    $disp = [uint32]0
    $rc = [MsixOffReg]::ORCreateKey($Parent, $SubKey, $null, 0, [IntPtr]::Zero, [ref]$key, [ref]$disp)
    if ($rc -ne 0) { throw "ORCreateKey failed (error $rc) for '$SubKey'" }
    return $key
}

function _MsixOfflineSetValueString {
    <#
    .SYNOPSIS
        Sets a REG_SZ string value on the given key. Use -Type to set
        REG_EXPAND_SZ instead.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]$Key,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Name,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Value,
        [ValidateSet('REG_SZ','REG_EXPAND_SZ')][string]$Type = 'REG_SZ'
    )
    # Encode as null-terminated UTF-16LE
    $bytes = [System.Text.Encoding]::Unicode.GetBytes($Value + "`0")
    $typeNum = if ($Type -eq 'REG_EXPAND_SZ') { [MsixOffReg]::REG_EXPAND_SZ } else { [MsixOffReg]::REG_SZ }
    $rc = [MsixOffReg]::ORSetValue($Key, $Name, $typeNum, $bytes, [uint32]$bytes.Length)
    if ($rc -ne 0) { throw "ORSetValue failed (error $rc) for '$Name'" }
}

function _MsixOfflineSetValueDword {
    <#
    .SYNOPSIS
        Sets a REG_DWORD value on the given key: a number from 0 to
        4294967295 (0xFFFFFFFF), or the same bits as a signed number, -1 for
        0xFFFFFFFF.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][IntPtr]$Key,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Name,
        [Parameter(Mandatory)][ValidateRange(-2147483648, 4294967295)][long]$Value
    )
    $bytes = [BitConverter]::GetBytes([uint32]($Value -band 4294967295))
    $rc = [MsixOffReg]::ORSetValue($Key, $Name, [MsixOffReg]::REG_DWORD, $bytes, [uint32]$bytes.Length)
    if ($rc -ne 0) { throw "ORSetValue (DWORD) failed (error $rc) for '$Name'" }
}

function _MsixOfflineSaveHive {
    <#
    .SYNOPSIS
        Persists an in-memory hive to disk via ORSaveHive. ORSaveHive will NOT
        overwrite an existing file — pass a new path and rename afterwards.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)][IntPtr]$Hive,
        [Parameter(Mandatory)][string]$Path,
        [uint32]$OsMajor = 6,
        [uint32]$OsMinor = 1
    )
    if ($Hive -eq [IntPtr]::Zero) { return $false }
    if (Test-Path -LiteralPath $Path) {
        throw "ORSaveHive will not overwrite an existing file: $Path"
    }
    $rc = [MsixOffReg]::ORSaveHive($Hive, $Path, $OsMajor, $OsMinor)
    return ($rc -eq 0)
}
