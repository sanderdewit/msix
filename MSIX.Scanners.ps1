# =============================================================================
# MSIX scanners (split from MSIX.Heuristics.ps1 in issue #38)
# -----------------------------------------------------------------------------
# Read-only inspectors that produce findings -- Get-Msix*Candidate / *Entry /
# *Hint / HeuristicFinding. None of these mutate the package.
# Mutator counterparts live in MSIX.PackageMutators.ps1; the auto-fix
# orchestrators in MSIX.AutoFix.ps1.
# =============================================================================


function _MsixEscapeSingleQuote {
    <#
    SECURITY: many findings embed package-derived values (handler names, DLL /
    VFS paths, AppIds, ...) into single-quoted PowerShell command fragments that
    an operator may copy-paste and run. A value containing a single quote would
    otherwise close the literal and inject commands into the suggested line.
    Doubling embedded single quotes keeps the value an inert literal. Returns a
    string safe to place between single quotes.
    #>
    param([string]$Value)
    return ([string]$Value).Replace("'", "''")
}


function _MsixResolveScanWorkspace {
    <#
    PERFORMANCE (#58): the read-only scanners used to each unpack the whole
    package independently, so a single Get-MsixHeuristicFinding / static-analysis
    run unpacked the package ~14 times. This helper lets a scanner accept a
    pre-unpacked workspace from its caller and skip its own unpack.

    Returns a descriptor:
      @{ Path = <workspace dir>; Owned = $true|$false }
    - When -WorkspacePath is supplied: returns it with Owned=$false (the caller
      unpacked it and is responsible for cleanup).
    - Otherwise: unpacks $PackagePath into a fresh workspace and returns it with
      Owned=$true (the scanner must pass it to _MsixRemoveScratch in its finally).

    The scanner pattern becomes:
      $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'unin'
      try { ... scan $ws.Path ... } finally { if ($ws.Owned) { _MsixRemoveScratch ... } }
    #>
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [AllowNull()][AllowEmptyString()][string]$WorkspacePath,
        [Parameter(Mandatory)][string]$Label
    )
    if ($WorkspacePath) {
        # Long-form normalize: a caller-supplied path may carry an 8.3 short
        # segment, which corrupts relative-path Substring math in scanners.
        return @{ Path = (Get-Item -LiteralPath $WorkspacePath).FullName; Owned = $false }
    }
    $toolsRoot = Get-MsixToolsRoot
    # Fail loudly on a missing package. Get-Item without -ErrorAction Stop emits a
    # NON-terminating error and returns $null, so the unpack was skipped and every
    # scanner returned nothing - producing a report that is indistinguishable from
    # a genuinely clean package. Same honesty rule as issue #140.
    $fileinfo  = Get-Item -LiteralPath $PackagePath -ErrorAction Stop
    $workspace = New-MsixWorkspace -PackageName "$($fileinfo.BaseName)-$Label"
    # If the unpack throws, the path is never returned and Owned never reaches a
    # caller, so nothing can clean it up (issue #150).
    try {
        $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('unpack', '/p', $fileinfo.FullName, '/d', $workspace, '/o')
        Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx unpack'
    } catch {
        _MsixRemoveScratch -Path $workspace
        throw
    }
    return @{ Path = $workspace; Owned = $true }
}


# ---------------------------------------------------------------------------
# Uninstaller / updater / desktop-shortcut scanners
# ---------------------------------------------------------------------------

function Get-MsixUninstallerCandidate {
    <#
    .SYNOPSIS
        Lists files inside the package that look like leftover installer or
        uninstaller artefacts. These commonly break MSIX install/uninstall flows
        and should usually be removed before publishing.

    .DESCRIPTION
        Pattern matches against well-known uninstaller filenames
        (uninst*.exe, unins*.exe, setup.exe, install.exe, autorun.inf,
        InstallShield/MSI scratch files).

        Detection-only — pair with Remove-MsixUninstallerArtifact to strip
        the matched files and the matching Uninstall\* registry leftovers.
        Feeds the `UninstallerArtifact` finding in Get-MsixHeuristicFinding.

    .PARAMETER PackagePath
        The .msix to scan (read-only).

    .EXAMPLE
        # List uninstaller leftovers, then remove them in a follow-up call
        Get-MsixUninstallerCandidate -PackagePath app.msix
        Remove-MsixUninstallerArtifact -PackagePath app.msix -SkipSigning

    .OUTPUTS
        [pscustomobject] one per match: Name, Path (package-relative), SizeBytes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $patterns = @(
        '^uninst.*\.exe$', '^unins.*\.exe$',
        '^setup\.exe$', '^install\.exe$',
        '^_isres.*$', '^autorun\.inf$',
        '^Setup\.msi$', '^uninstall\.exe$',
        '^uninstaller.*\.exe$'
    )
    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'unin'
    $workspace = $ws.Path
    try {
        Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue |
            Where-Object {
                $name = $_.Name
                ($patterns | Where-Object { $name -match $_ }).Count -gt 0
            } |
            ForEach-Object {
                [pscustomobject]@{
                    Name      = $_.Name
                    Path      = $_.FullName.Substring($workspace.Length + 1)
                    SizeBytes = $_.Length
                }
            }
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}


function Get-MsixUpdaterCandidate {
    <#
    .SYNOPSIS
        Lists files inside the package that look like auto-updater binaries or
        scheduled-task artefacts. Auto-updaters typically fail (or worse,
        damage the install) inside the MSIX container and should be removed
        before publishing.

    .DESCRIPTION
        Pattern matches against well-known auto-updater filename shapes
        (Updater.exe, *UpdateSvc*.exe, *Sparkle*.dll, *Squirrel*.exe,
        GoogleUpdate*.exe, MicrosoftEdgeUpdate*.exe, omaha*.exe,
        *AutoUpdater*.exe, *MaintenanceService*.exe) and flags any *.xml
        shipped under a Tasks\ or VFS\Windows\Tasks\ folder as scheduled-task
        artefacts.

        Detection-only — pair with Remove-MsixUpdaterArtifact to strip the
        matched files. Feeds the `UpdaterArtifact` finding in
        Get-MsixHeuristicFinding.

        False-positive guard: filenames also matching PSF helpers, MSVC /
        UCRT redistributables, or the MSIX runtime itself are skipped.

    .PARAMETER PackagePath
        The .msix to scan (read-only).

    .EXAMPLE
        # List updater leftovers, then remove them in a follow-up call
        Get-MsixUpdaterCandidate -PackagePath app.msix
        Remove-MsixUpdaterArtifact -PackagePath app.msix -SkipSigning

    .OUTPUTS
        [pscustomobject] one per match: RelativePath, LeafName, Kind
        ('Binary' or 'ScheduledTask'), Reason.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $patterns = @(
        '^.*updater?\.exe$',
        '^.*updatesvc.*\.exe$',
        '^.*sparkle.*\.(dll|exe)$',
        '^.*squirrel.*\.exe$',
        '^GoogleUpdate.*\.exe$',
        '^MicrosoftEdgeUpdate.*\.exe$',
        '^omaha.*\.exe$',
        '^.*autoupdater?.*\.exe$',
        '^.*maintenanceservice.*\.exe$',
        '^.*winsparkle.*\.(dll|exe)$'
    )
    $excludePatterns = @('^psf', '^msvc', '^vcruntime', '^api-ms-win-', '^msix')

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'upd'
    $workspace = $ws.Path
    try {
        Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue |
            ForEach-Object {
                $leaf = $_.Name
                $rel  = $_.FullName.Substring($workspace.Length + 1)

                # False-positive guard
                $skip = $false
                foreach ($ex in $excludePatterns) {
                    if ($leaf -match $ex) { $skip = $true; break }
                }
                if ($skip) { return }

                # Binary signal
                $matched = $null
                foreach ($p in $patterns) {
                    if ($leaf -match $p) { $matched = $p; break }
                }
                if ($matched) {
                    [pscustomobject]@{
                        RelativePath = $rel
                        LeafName     = $leaf
                        Kind         = 'Binary'
                        Reason       = "Matches updater binary pattern: $matched"
                    }
                    return
                }

                # Scheduled-task XML signal
                if ($leaf -match '\.xml$') {
                    $relLower = $rel.ToLowerInvariant()
                    if ($relLower -match '(^|\\)tasks\\' -or $relLower -match '\\vfs\\windows\\tasks\\') {
                        [pscustomobject]@{
                            RelativePath = $rel
                            LeafName     = $leaf
                            Kind         = 'ScheduledTask'
                            Reason       = 'Scheduled task XML under Tasks/'
                        }
                    }
                }
            }
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}


function Get-MsixUninstallRegistryEntry {
    <#
    .SYNOPSIS
        Reads the package's virtualized HKLM hive (Registry.dat) and returns
        the Uninstall\* subkeys baked in by the original installer. These are
        leftover and don't function inside an MSIX container.

    .DESCRIPTION
        Parses Registry.dat in-memory via offreg.dll (Offline Registry API).
        Walks SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall and the
        WOW6432Node equivalent, captures DisplayName / DisplayVersion /
        Publisher / UninstallString for each entry.

        Works WITHOUT elevation. The original implementation used reg.exe load
        which requires SeBackupPrivilege + SeRestorePrivilege regardless of
        mount point (HKLM, HKU, HKCU). offreg.dll parses the hive from disk
        without mounting it into the live registry, so no privileges are needed.

    .PARAMETER PackagePath
        The .msix file (read-only).

    .EXAMPLE
        # Surface leftover uninstall registry entries (no elevation required)
        Get-MsixUninstallRegistryEntry -PackagePath app.msix |
            Select-Object DisplayName, Publisher, UninstallString

    .OUTPUTS
        [pscustomobject[]] each with KeyName, DisplayName, DisplayVersion,
        Publisher, UninstallString, FullPath. Returns an empty array when
        Registry.dat has no Uninstall\* subkeys.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'uninreg'
    $workspace = $ws.Path
    try {
        $datPath = Join-Path -Path $workspace -ChildPath 'Registry.dat'
        if (-not (Test-Path -LiteralPath $datPath)) {
            Write-MsixLog -Level Info -Message 'No Registry.dat in package.'
            return @()
        }

        $hive = _MsixOpenOfflineHive -Path $datPath
        try {
            $entries = [System.Collections.Generic.List[object]]::new()
            foreach ($branch in @(
                'REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall',
                'REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'
            )) {
                $branchKey = _MsixOfflineOpenKey -Parent $hive -SubKey $branch
                if ($branchKey -eq [IntPtr]::Zero) { continue }
                try {
                    foreach ($child in (_MsixOfflineEnumSubKeys -Key $branchKey)) {
                        $entries.Add([pscustomobject]@{
                            KeyName         = $child
                            DisplayName     = _MsixOfflineGetValue -Parent $hive -SubKey "$branch\$child" -Name 'DisplayName'
                            DisplayVersion  = _MsixOfflineGetValue -Parent $hive -SubKey "$branch\$child" -Name 'DisplayVersion'
                            Publisher       = _MsixOfflineGetValue -Parent $hive -SubKey "$branch\$child" -Name 'Publisher'
                            UninstallString = _MsixOfflineGetValue -Parent $hive -SubKey "$branch\$child" -Name 'UninstallString'
                            FullPath        = "HKLM:\$($branch -replace 'REGISTRY\\MACHINE\\', '')\$child"
                        })
                    }
                } finally {
                    _MsixOfflineCloseKey -Key $branchKey
                }
            }
            return $entries.ToArray()
        } finally {
            _MsixCloseOfflineHive -Hive $hive
        }
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}


#region Run-keys (HKLM\Run autostart) ---------------------------------------

function Get-MsixRunKeyEntry {
    <#
    .SYNOPSIS
        Lists the HKLM/HKCU \…\Run\* entries declared by the package — usually
        baked in by the original installer. These don't fire under MSIX and
        admins typically remove them or replace with a startScript.

    .DESCRIPTION
        Inspects Registry.dat and User.dat hives shipped in the package by
        parsing them with offreg.dll (no elevation, no live mount) and
        enumerating the values under each hive's
        Software\Microsoft\Windows\CurrentVersion\Run (and the WOW6432Node
        variant) key. Feeds the `RunKey` finding in Get-MsixHeuristicFinding,
        which in turn drives the `ManifestFix:StartupTask` recommendation when
        the package has no windows.startupTask extension declared.

        This replaces the previous raw-string Unicode scan of the whole hive,
        which was vulnerable to ReDoS / memory blow-up on a hostile hive and
        produced both false positives (matches in unrelated binary noise) and
        false negatives (strings not 2-byte aligned).

    .PARAMETER PackagePath
        The .msix to scan (read-only).

    .EXAMPLE
        # Find Run-key autostart leftovers
        Get-MsixRunKeyEntry -PackagePath app.msix

    .OUTPUTS
        [pscustomobject[]] each with Hive ('Registry.dat' or 'User.dat'),
        Match (the logical Run-key path including the value name), Name (the
        value name = autostart entry), and Command (the value data).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'runkeys'
    $workspace = $ws.Path
    try {
        # MSIX packages ship Registry.dat (HKLM) + User.dat (HKCU) for the
        # virtual hive. The branch prefix differs: Registry.dat carries the
        # REGISTRY\MACHINE root, User.dat is rooted at the user hive directly.
        $hiveBranches = @{
            'Registry.dat' = @(
                'REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'
                'REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            )
            'User.dat' = @(
                'Software\Microsoft\Windows\CurrentVersion\Run'
                'Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'
            )
        }

        $hits = [System.Collections.Generic.List[object]]::new()
        foreach ($dat in @('Registry.dat','User.dat')) {
            $datPath = Join-Path -Path $workspace -ChildPath $dat
            if (-not (Test-Path -LiteralPath $datPath)) { continue }
            try {
                _MsixWithOfflineHive -Path $datPath -ScriptBlock {
                    param($hive)
                    foreach ($branch in $hiveBranches[$dat]) {
                        $runKey = _MsixOfflineOpenKey -Parent $hive -SubKey $branch
                        if ($runKey -eq [IntPtr]::Zero) { continue }
                        try {
                            foreach ($name in (_MsixOfflineEnumValueNames -Key $runKey)) {
                                if ([string]::IsNullOrEmpty($name)) { continue }  # skip default value
                                $command = _MsixOfflineGetValue -Parent $hive -SubKey $branch -Name $name
                                $hits.Add([pscustomobject]@{
                                    Hive    = $dat
                                    Match   = "$branch\$name"
                                    Name    = $name
                                    Command = $command
                                })
                            }
                        } finally {
                            _MsixOfflineCloseKey -Key $runKey
                        }
                    }
                }
            } catch { Write-MsixLog -Level Debug -Message "Run-key scan failed for $dat`: $_" }
        }
        return $hits.ToArray() | Sort-Object Hive,Match -Unique
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}
#endregion
#region Shell context-menu entries -------------------------------------------

# ---------------------------------------------------------------------------
# Registry path -> package VFS path
# ---------------------------------------------------------------------------
# The canonical MSIX VFS folder names: the FOLDERID -> VFS mapping the MSIX
# runtime, the MSIX Packaging Tool and the converter's VfsPathMapper use. A
# Registry.dat folder token names its VFS folder directly:
# [{ProgramFilesX86}]\App\x.dll lives at VFS\ProgramFilesX86\App\x.dll. The
# module used to map four of them to folders MSIX does not have
# (VFS\ProgramFiles(x86), VFS\System, VFS\ProgramData, VFS\AppData\Roaming,
# VFS\AppData\Local) and returned such a path even when nothing was there, so
# every declaration built from it named a DLL or executable that was not in
# the package: K-Lite Codec Pack's thumbnail/property handlers all pointed at
# VFS\ProgramFiles(x86)\... while the payload is under VFS\ProgramFilesX86\.
$script:MsixVfsFolderNames = @(
    'ProgramFilesX64', 'ProgramFilesX86', 'ProgramFilesCommonX64', 'ProgramFilesCommonX86',
    'SystemX64', 'SystemX86', 'Windows', 'Fonts',
    'Common AppData', 'AppData', 'Local AppData', 'LocalAppDataLow',
    'UserProgramFiles', 'Common Programs', 'Common Desktop', 'Common Documents', 'Profile', 'Personal',
    'AppVSystem32Catroot', 'AppVSystem32Catroot2', 'AppVSystem32DriversEtc',
    'AppVSystem32Driverstore', 'AppVSystem32Logfiles', 'AppVSystem32Spool'
)
# Other spellings of the same folders that registry values (older tools, App-V
# style tokens, this module's own earlier tables) use.
$script:MsixVfsFolderAliases = @{
    'ProgramFiles6432'       = 'ProgramFilesX64'
    'ProgramFilesCommon6432' = 'ProgramFilesCommonX64'
    'System'                 = 'SystemX64'
    'CommonAppData'          = 'Common AppData'
    'ProgramData'            = 'Common AppData'
    'LocalAppData'           = 'Local AppData'
    'RoamingAppData'         = 'AppData'
}

function _MsixResolveVfsFolderToken {
    <#
    The canonical VFS folder for a registry folder-token name ('ProgramFilesX86',
    'Common AppData', the older 'CommonAppData', ...): the folder name, '' for
    the package root ([{AppVPackageRoot}]), or $null for a token that is not a
    package folder ([{AppVCurrentUserSID}], [{Common Programs}] shortcuts, ...
    are not resolved here unless listed above).
    #>
    [OutputType([string])]
    param([string]$Token)
    if ([string]::IsNullOrWhiteSpace($Token)) { return $null }
    $t = $Token.Trim()
    if ($t -eq 'AppVPackageRoot') { return '' }
    $canonical = @($script:MsixVfsFolderNames | Where-Object { $_ -eq $t }) | Select-Object -First 1
    if ($canonical) { return $canonical }
    foreach ($alias in $script:MsixVfsFolderAliases.Keys) {
        if ($alias -eq $t) { return $script:MsixVfsFolderAliases[$alias] }
    }
    return $null
}

function _MsixConvertRegPathToVfs {
    <#
    Pure mapping of a folder-token path to its package-relative VFS path, with
    no file-system check: '[{ProgramFilesX86}]\App\x.dll' ->
    'VFS\ProgramFilesX86\App\x.dll'; '[{AppVPackageRoot}]\bin\x.dll' ->
    'bin\x.dll'. Returns $null for a value that is not token-shaped, an unknown
    token, or a path with '..' segments (SECURITY: a hostile Registry.dat must
    not map outside the package).
    #>
    [OutputType([string])]
    param([string]$RegPath)
    if ([string]::IsNullOrWhiteSpace($RegPath)) { return $null }
    $value = $RegPath.Trim().Trim('"')
    if ($value -notmatch '^\[\{([^}\]]+)\}\](.*)$') { return $null }
    $token = $Matches[1]
    $rest  = $Matches[2].Replace('/', '\').TrimStart('\')
    $folder = _MsixResolveVfsFolderToken -Token $token
    if ($null -eq $folder) { return $null }
    $vfsRel = if ($folder -eq '') { $rest } elseif ($rest) { "VFS\$folder\$rest" } else { "VFS\$folder" }
    if (-not $vfsRel -or $vfsRel -match '(^|[\\/])\.\.([\\/]|$)') { return $null }
    return $vfsRel
}

function _MsixGetHostVfsFolderMap {
    # This host's absolute folders and the VFS folder each maps to, longest
    # first, so 'C:\Program Files\Common Files' wins over 'C:\Program Files'.
    # 64-bit folders come from ProgramW6432 / CommonProgramW6432 and
    # %windir%\System32, so a 32-bit host process still maps them right.
    [OutputType([object[]])]
    param()
    $is64    = [Environment]::Is64BitOperatingSystem
    $windows = [Environment]::GetFolderPath('Windows')
    $pf      = $env:ProgramW6432
    if (-not $pf) { $pf = [Environment]::GetFolderPath('ProgramFiles') }
    $cpf     = $env:CommonProgramW6432
    if (-not $cpf) { $cpf = [Environment]::GetFolderPath('CommonProgramFiles') }
    $nativeProgramFiles = 'ProgramFilesX86'; $nativeCommon = 'ProgramFilesCommonX86'; $nativeSystem = 'SystemX86'
    if ($is64) { $nativeProgramFiles = 'ProgramFilesX64'; $nativeCommon = 'ProgramFilesCommonX64'; $nativeSystem = 'SystemX64' }
    $map = @(
        @{ Abs = $pf;                                                       Vfs = $nativeProgramFiles }
        @{ Abs = [Environment]::GetFolderPath('ProgramFilesX86');           Vfs = 'ProgramFilesX86' }
        @{ Abs = $cpf;                                                      Vfs = $nativeCommon }
        @{ Abs = [Environment]::GetFolderPath('CommonProgramFilesX86');     Vfs = 'ProgramFilesCommonX86' }
        @{ Abs = $(if ($windows) { Join-Path -Path $windows -ChildPath 'System32' }); Vfs = $nativeSystem }
        @{ Abs = $(if ($windows -and $is64) { Join-Path -Path $windows -ChildPath 'SysWOW64' }); Vfs = 'SystemX86' }
        @{ Abs = [Environment]::GetFolderPath('Fonts');                     Vfs = 'Fonts' }
        @{ Abs = $windows;                                                  Vfs = 'Windows' }
        @{ Abs = [Environment]::GetFolderPath('CommonApplicationData');     Vfs = 'Common AppData' }
        @{ Abs = [Environment]::GetFolderPath('ApplicationData');           Vfs = 'AppData' }
        @{ Abs = [Environment]::GetFolderPath('LocalApplicationData');      Vfs = 'Local AppData' }
    )
    return @($map | Where-Object { $_.Abs } |
        ForEach-Object { [pscustomobject]@{ Abs = ([string]$_.Abs).TrimEnd('\'); Vfs = $_.Vfs } } |
        Sort-Object -Property @{ Expression = { $_.Abs.Length }; Descending = $true })
}

function _MsixAbsoluteToVfsRelativeDirect {
    <#
    .SYNOPSIS
        Translates an absolute DLL path (from Registry.dat) to a VFS-relative
        path within an already-unpacked MSIX workspace.
        Returns $null if the file cannot be mapped / does not exist in the package.

    .DESCRIPTION
        Environment variables are expanded first (REG_EXPAND_SZ values such as
        %ProgramFiles%\App\x.dll). Every host folder the path starts with is
        tried, longest first, with its canonical VFS folder name; the first
        file that exists in the workspace wins.
    #>
    param([string]$AbsPath, [string]$WorkspacePath)
    if (-not $AbsPath -or -not $WorkspacePath) { return $null }
    $path = [Environment]::ExpandEnvironmentVariables($AbsPath.Trim().Trim('"'))
    foreach ($m in (_MsixGetHostVfsFolderMap)) {
        $under = $path.StartsWith($m.Abs + '\', [StringComparison]::OrdinalIgnoreCase)
        if (-not $under) { continue }
        $rel    = $path.Substring($m.Abs.Length).TrimStart('\')
        $vfsRel = "VFS\$($m.Vfs)\$rel"
        # SECURITY: reject path-traversal segments so a hostile Registry.dat
        # cannot map to a file outside the package workspace.
        if ($vfsRel -match '(^|[\\/])\.\.([\\/]|$)') { return $null }
        if (Test-Path -LiteralPath (Join-Path -Path $WorkspacePath -ChildPath $vfsRel) -PathType Leaf) { return $vfsRel }
    }
    return $null
}


function _MsixRegPathToVfsRelative {
    <#
    .SYNOPSIS
        Translates an MSIX folder-variable DLL path (e.g. [{ProgramFilesX64}]\app\foo.dll)
        stored in Registry.dat to a VFS-relative path within an already-unpacked workspace.
        Falls through to _MsixAbsoluteToVfsRelativeDirect for plain absolute paths.
        Returns $null if the path cannot be mapped or the file is not present in the package.

    .DESCRIPTION
        Shared by the service, COM, shell-handler and context-menu scanners. A
        path that maps but is not in the package returns $null: the entry is
        then not auto-fixable, and the auto-fix stage skips it with a warning
        instead of declaring a file that does not exist.
    #>
    param([string]$RegPath, [string]$WorkspacePath)
    if (-not $RegPath) { return $null }
    $value = $RegPath.Trim().Trim('"')

    # Folder-variable format: [{VarName}]\rest\of\path
    if ($value -match '^\[\{') {
        $vfsRel = _MsixConvertRegPathToVfs -RegPath $value
        if (-not $vfsRel -or -not $WorkspacePath) { return $null }
        if (Test-Path -LiteralPath (Join-Path -Path $WorkspacePath -ChildPath $vfsRel) -PathType Leaf) { return $vfsRel }
        return $null
    }

    # Plain absolute path fallback
    return _MsixAbsoluteToVfsRelativeDirect -AbsPath $value -WorkspacePath $WorkspacePath
}

# Where Registry.dat can hold COM classes. A 64-bit program in the package looks
# in the first key, a 32-bit program in the second (in an x86 package also in the
# first). On a PC the third is another name for the second, but not in a package:
# no program looks there. A class in a key where the program does not look works
# only when the manifest declares it.
$script:MsixClsidBranches = @(
    'REGISTRY\MACHINE\SOFTWARE\Classes\CLSID'
    'REGISTRY\MACHINE\SOFTWARE\Classes\WOW6432Node\CLSID'
    'REGISTRY\MACHINE\SOFTWARE\WOW6432Node\Classes\CLSID'
)

function _MsixGetClsidInProcServerPath {
    param([IntPtr]$Hive, [string]$Clsid)
    foreach ($prefix in $script:MsixClsidBranches) {
        $v = _MsixOfflineGetValue -Parent $Hive -SubKey "$prefix\$Clsid\InProcServer32" -Name ''
        if ($v) { return $v }
    }
    return $null
}

function _MsixExtractExecutableFromCommandLine {
    param([string]$CommandLine)
    if (-not $CommandLine) { return $null }
    $s = $CommandLine.Trim()
    if ($s -match '^(?i)\\\?\?\\(.+)$') { $s = $matches[1] }
    if ($s -match '^"([^"]+\.exe)"') { return $matches[1] }
    if ($s -match '^(.*?\.exe)(\s|$)') { return $matches[1] }
    return $s
}


function Get-MsixShellContextMenuEntry {
    <#
    .SYNOPSIS
        Scans the package's Registry.dat for shell verbs (Classes\*\shell\…) and
        shellex COM handlers (Classes\*\shellex\ContextMenuHandlers\…) that are
        invisible in File Explorer when outside the MSIX container.

    .DESCRIPTION
        Loads Registry.dat via reg.exe into a temporary HKCU hive (no
        elevation required) and extracts full key paths, CLSIDs, absolute
        DLL paths, and package-relative VFS paths.

        Returned objects have these properties:
          Type         'ShellVerb' or 'ShellExt'
          Target       '*', 'Directory', 'Directory\Background', …
          VerbName     (ShellVerb) the verb label, e.g. 'Open with Notepad++'
          HandlerName  (ShellExt)  handler key name, often same as display name
          Command      (ShellVerb) the command string
          Clsid        (ShellExt)  GUID string e.g. '{AAAA-...}'
          DllPath      (ShellExt)  absolute InProcServer32 path
          VfsDllPath   (ShellExt)  package-relative VFS path if DLL found in pkg

        Uses offreg.dll (Offline Registry API) to parse Registry.dat in memory.
        No elevation required.

        Surfaces `ShellVerb` and `ShellExt` findings via Get-MsixHeuristicFinding;
        ShellExt entries with a resolved Clsid + VfsDllPath are auto-fixable
        through the `AddLegacyContextMenu` stage of Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER PackagePath
        The .msix file to inspect.

    .EXAMPLE
        # Surface all shell verbs and shellex handlers (no elevation required)
        Get-MsixShellContextMenuEntry -PackagePath app.msix |
            Format-Table Type, Target, VerbName, HandlerName, Clsid, VfsDllPath

    .OUTPUTS
        [pscustomobject[]] with Type, Target, VerbName/HandlerName, Command,
        Clsid, DllPath, VfsDllPath as documented above.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'shellctx'
    $workspace = $ws.Path
    try {
        $datPath = Join-Path -Path $workspace -ChildPath 'Registry.dat'
        if (-not (Test-Path -LiteralPath $datPath)) { return @() }

        $results = [System.Collections.Generic.List[object]]::new()
        $clsidGuidRegex = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'

        $hive = _MsixOpenOfflineHive -Path $datPath
        try {
            # Targets the shell uses for context-menu handlers. 'Folder' (issue
            # #80) covers folders incl. 7-Zip's handler; 'Directory' is
            # filesystem dirs; 'Drive' covers drive roots.
            foreach ($target in @('*', 'Directory', 'Directory\Background', 'Folder', 'Drive', 'AllFilesystemObjects')) {
                $tgtClean = $target

                # ── Shell verbs: Classes\<target>\shell\<verb>
                $shellPath = "REGISTRY\MACHINE\SOFTWARE\Classes\$target\shell"
                $shellKey  = _MsixOfflineOpenKey -Parent $hive -SubKey $shellPath
                if ($shellKey -ne [IntPtr]::Zero) {
                    try {
                        foreach ($verbName in (_MsixOfflineEnumSubKeys -Key $shellKey)) {
                            $verbPath = "$shellPath\$verbName"
                            $ech = _MsixOfflineGetValue -Parent $hive -SubKey $verbPath -Name 'ExplorerCommandHandler'
                            if ($ech) {
                                if ($ech -notmatch '^\{') { $ech = "{$ech}" }
                                $dll = $null; $vfsDll = $null
                                if ($ech -match $clsidGuidRegex) {
                                    $dll = _MsixGetClsidInProcServerPath -Hive $hive -Clsid $ech
                                    if ($dll) { $vfsDll = _MsixRegPathToVfsRelative -RegPath $dll -WorkspacePath $workspace }
                                }
                                $results.Add([pscustomobject]@{
                                    Type        = 'ShellExt'
                                    Target      = $tgtClean
                                    HandlerName = $verbName
                                    Command     = $null
                                    Clsid       = $ech
                                    DllPath     = $dll
                                    VfsDllPath  = $vfsDll
                                })
                            } else {
                                $cmd = _MsixOfflineGetValue -Parent $hive -SubKey "$verbPath\command" -Name ''
                                $results.Add([pscustomobject]@{
                                    Type       = 'ShellVerb'
                                    Target     = $tgtClean
                                    VerbName   = $verbName
                                    Command    = $cmd
                                    Clsid      = $null
                                    DllPath    = $null
                                    VfsDllPath = $null
                                })
                            }
                        }
                    } finally {
                        _MsixOfflineCloseKey -Key $shellKey
                    }
                }

                # ── shellex COM handlers: Classes\<target>\shellex\ContextMenuHandlers\<name>
                $shexPath = "REGISTRY\MACHINE\SOFTWARE\Classes\$target\shellex\ContextMenuHandlers"
                $shexKey  = _MsixOfflineOpenKey -Parent $hive -SubKey $shexPath
                if ($shexKey -ne [IntPtr]::Zero) {
                    try {
                        foreach ($handlerName in (_MsixOfflineEnumSubKeys -Key $shexKey)) {
                            $clsid = _MsixOfflineGetValue -Parent $hive -SubKey "$shexPath\$handlerName" -Name ''
                            if ($clsid -and $clsid -notmatch '^\{') { $clsid = "{$clsid}" }
                            $dll = $null; $vfsDll = $null
                            if ($clsid -and $clsid -match $clsidGuidRegex) {
                                $dll = _MsixGetClsidInProcServerPath -Hive $hive -Clsid $clsid
                                if ($dll) { $vfsDll = _MsixRegPathToVfsRelative -RegPath $dll -WorkspacePath $workspace }
                            }
                            $results.Add([pscustomobject]@{
                                Type        = 'ShellExt'
                                Target      = $tgtClean
                                HandlerName = $handlerName
                                Command     = $null
                                Clsid       = $clsid
                                DllPath     = $dll
                                VfsDllPath  = $vfsDll
                            })
                        }
                    } finally {
                        _MsixOfflineCloseKey -Key $shexKey
                    }
                }

                # ── shellex COM handlers: Classes\<target>\shellex\DragDropHandlers\<name>
                $ddPath = "REGISTRY\MACHINE\SOFTWARE\Classes\$target\shellex\DragDropHandlers"
                $ddKey  = _MsixOfflineOpenKey -Parent $hive -SubKey $ddPath
                if ($ddKey -ne [IntPtr]::Zero) {
                    try {
                        foreach ($handlerName in (_MsixOfflineEnumSubKeys -Key $ddKey)) {
                            $clsid = _MsixOfflineGetValue -Parent $hive -SubKey "$ddPath\$handlerName" -Name ''
                            if ($clsid -and $clsid -notmatch '^\{') { $clsid = "{$clsid}" }
                            $dll = $null; $vfsDll = $null
                            if ($clsid -and $clsid -match $clsidGuidRegex) {
                                $dll = _MsixGetClsidInProcServerPath -Hive $hive -Clsid $clsid
                                if ($dll) { $vfsDll = _MsixRegPathToVfsRelative -RegPath $dll -WorkspacePath $workspace }
                            }
                            $results.Add([pscustomobject]@{
                                Type        = 'DragDrop'
                                Target      = $tgtClean
                                HandlerName = $handlerName
                                Command     = $null
                                Clsid       = $clsid
                                DllPath     = $dll
                                VfsDllPath  = $vfsDll
                            })
                        }
                    } finally {
                        _MsixOfflineCloseKey -Key $ddKey
                    }
                }
            }
        } finally {
            _MsixCloseOfflineHive -Hive $hive
        }

        # Deduplicate
        $seen = @{}
        return @($results | Where-Object {
            $key = "$($_.Type)|$($_.Target)|$(if ($_.Type -eq 'ShellVerb') { $_.VerbName } else { $_.HandlerName })"
            if (-not $seen[$key]) { $seen[$key] = $true; $true } else { $false }
        })
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}
#endregion
#region Packaged service entries --------------------------------------------

function Get-MsixServiceEntry {
    <#
    .SYNOPSIS
        Scans Registry.dat for Windows service registrations that can be
        converted to a desktop6 windows.service manifest declaration.

    .DESCRIPTION
        Reads HKLM\SYSTEM\*\Services entries from the package registry hive,
        captures ImagePath/ObjectName/Start/DependOnService, and resolves
        package-bundled service executables to VFS-relative paths. Entries with
        a VFS-resolved executable can be auto-fixed with Add-MsixService.

    .PARAMETER PackagePath
        The .msix file to inspect.

    .OUTPUTS
        [pscustomobject[]] with Name, ImagePath, Executable, VfsExecutable,
        StartupType, StartAccount, Dependencies, CanAutoFix.
    .EXAMPLE
        # Which Windows services does this capture carry?
        Get-MsixServiceEntry -PackagePath app.msix

    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'services'
    $workspace = $ws.Path
    try {
        $datPath = Join-Path -Path $workspace -ChildPath 'Registry.dat'
        if (-not (Test-Path -LiteralPath $datPath)) { return @() }

        $results = [System.Collections.Generic.List[object]]::new()
        $hive = _MsixOpenOfflineHive -Path $datPath
        try {
            foreach ($branch in @(
                'REGISTRY\MACHINE\SYSTEM\CurrentControlSet\Services',
                'REGISTRY\MACHINE\SYSTEM\ControlSet001\Services'
            )) {
                $servicesKey = _MsixOfflineOpenKey -Parent $hive -SubKey $branch
                if ($servicesKey -eq [IntPtr]::Zero) { continue }
                try {
                    foreach ($name in (_MsixOfflineEnumSubKeys -Key $servicesKey)) {
                        $svcPath = "$branch\$name"
                        $imagePath = _MsixOfflineGetValue -Parent $hive -SubKey $svcPath -Name 'ImagePath'
                        if (-not $imagePath) { continue }

                        $exe = _MsixExtractExecutableFromCommandLine -CommandLine $imagePath
                        $vfsExe = _MsixRegPathToVfsRelative -RegPath $exe -WorkspacePath $workspace
                        # SCM Start values: 0=boot, 1=system (kernel drivers),
                        # 2=auto, 3=demand/manual, 4=DISABLED. Only 2 and 3 map
                        # to a packaged-service StartupType; anything else must
                        # never be auto-fixed - re-declaring a disabled service
                        # would silently re-enable it, and boot/system drivers
                        # cannot be packaged at all.
                        $startRaw = _MsixOfflineGetValue -Parent $hive -SubKey $svcPath -Name 'Start'
                        $startupType = switch ([string]$startRaw) {
                            '2' { 'auto'; break }
                            '3' { 'demand'; break }
                            default { $null }
                        }

                        $objectName = _MsixOfflineGetValue -Parent $hive -SubKey $svcPath -Name 'ObjectName'
                        $startAccount = switch -Regex ([string]$objectName) {
                            'LocalSystem|^$' { 'localSystem'; break }
                            'LocalService'   { 'localService'; break }
                            'NetworkService' { 'networkService'; break }
                            default          { $null }
                        }

                        $deps = @(_MsixOfflineGetValue -Parent $hive -SubKey $svcPath -Name 'DependOnService' |
                            ForEach-Object { $_ } | Where-Object { $_ })

                        $results.Add([pscustomobject]@{
                            Name          = $name
                            ImagePath     = $imagePath
                            Executable    = $exe
                            VfsExecutable = $vfsExe
                            StartupType   = $startupType
                            StartRaw      = [string]$startRaw
                            StartAccount  = $startAccount
                            Dependencies  = $deps
                            CanAutoFix    = [bool]($vfsExe -and $startAccount -and $startupType)
                        })
                    }
                } finally {
                    _MsixOfflineCloseKey -Key $servicesKey
                }
            }
        } finally {
            _MsixCloseOfflineHive -Hive $hive
        }

        $seen = @{}
        return @($results | Where-Object {
            if (-not $seen[$_.Name]) { $seen[$_.Name] = $true; $true } else { $false }
        })
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}
#endregion
#region Shell preview/thumbnail handler entries -----------------------------

function Get-MsixShellHandlerEntry {
    <#
    .SYNOPSIS
        Scans Registry.dat for preview/property/thumbnail shell handlers that
        can be expressed via Add-MsixShellHandlerExtension.

    .DESCRIPTION
        Looks for extension or ProgID shellex registrations under HKCR:
          Preview   -> shellex\{8895b1c6-b41f-4c1c-a562-0d564250836f}
          Thumbnail -> shellex\{e357fccd-a995-4576-b01f-234630154e96}
          Property  -> shellex\PropertyHandler

        Returned entries include the file type, CLSID, original DLL path, and
        package-relative VFS DLL when it can be resolved.
    .EXAMPLE
        # Preview/thumbnail/property handlers registered in the captured registry
        Get-MsixShellHandlerEntry -PackagePath app.msix

    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'shellhandlers'
    $workspace = $ws.Path
    try {
        $datPath = Join-Path -Path $workspace -ChildPath 'Registry.dat'
        if (-not (Test-Path -LiteralPath $datPath)) { return @() }

        $handlerKeys = @(
            [pscustomobject]@{ Kind = 'Preview';   SubKey = 'shellex\{8895b1c6-b41f-4c1c-a562-0d564250836f}' }
            [pscustomobject]@{ Kind = 'Thumbnail'; SubKey = 'shellex\{e357fccd-a995-4576-b01f-234630154e96}' }
            [pscustomobject]@{ Kind = 'Property';  SubKey = 'shellex\PropertyHandler' }
        )
        $clsidGuidRegex = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'
        $results = [System.Collections.Generic.List[object]]::new()

        $hive = _MsixOpenOfflineHive -Path $datPath
        try {
            $classesRoot = 'REGISTRY\MACHINE\SOFTWARE\Classes'
            $classesKey = _MsixOfflineOpenKey -Parent $hive -SubKey $classesRoot
            if ($classesKey -eq [IntPtr]::Zero) { return @() }
            try {
                foreach ($ext in (_MsixOfflineEnumSubKeys -Key $classesKey)) {
                    if ($ext -notmatch '^\.') { continue }
                    $progId = _MsixOfflineGetValue -Parent $hive -SubKey "$classesRoot\$ext" -Name ''
                    $targets = @($ext)
                    if ($progId) { $targets += $progId }

                    foreach ($target in ($targets | Sort-Object -Unique)) {
                        foreach ($h in $handlerKeys) {
                            $clsid = _MsixOfflineGetValue -Parent $hive -SubKey "$classesRoot\$target\$($h.SubKey)" -Name ''
                            if (-not $clsid) { continue }
                            if ($clsid -notmatch '^\{') { $clsid = "{$clsid}" }
                            if ($clsid -notmatch $clsidGuidRegex) { continue }

                            $dll = _MsixGetClsidInProcServerPath -Hive $hive -Clsid $clsid
                            $vfsDll = if ($dll) { _MsixRegPathToVfsRelative -RegPath $dll -WorkspacePath $workspace } else { $null }
                            $results.Add([pscustomobject]@{
                                Kind       = $h.Kind
                                FileType   = $ext.ToLowerInvariant()
                                # Lowercased end-to-end: Add-MsixShellHandlerExtension's
                                # FtaName pattern is ^[a-z0-9.-]+$, so an uppercase
                                # extension key (.TXT) must not leak through here.
                                FtaName    = (($ext.TrimStart('.')) + $h.Kind).ToLowerInvariant()
                                Clsid      = $clsid
                                DllPath    = $dll
                                VfsDllPath = $vfsDll
                                CanAutoFix = [bool]($vfsDll)
                            })
                        }
                    }
                }
            } finally {
                _MsixOfflineCloseKey -Key $classesKey
            }

            # Property handlers have a SECOND (and canonical) registration
            # point outside HKCR: SOFTWARE\Microsoft\Windows\CurrentVersion\
            # PropertySystem\PropertyHandlers\<.ext> with the CLSID as the
            # default value. shellex\PropertyHandler (scanned above) is the
            # legacy/alternate spot; most real handlers only register here.
            $propRoot = 'REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\PropertySystem\PropertyHandlers'
            $propKey = _MsixOfflineOpenKey -Parent $hive -SubKey $propRoot
            if ($propKey -ne [IntPtr]::Zero) {
                try {
                    foreach ($ext in (_MsixOfflineEnumSubKeys -Key $propKey)) {
                        if ($ext -notmatch '^\.') { continue }
                        $clsid = _MsixOfflineGetValue -Parent $hive -SubKey "$propRoot\$ext" -Name ''
                        if (-not $clsid) { continue }
                        if ($clsid -notmatch '^\{') { $clsid = "{$clsid}" }
                        if ($clsid -notmatch $clsidGuidRegex) { continue }

                        $dll = _MsixGetClsidInProcServerPath -Hive $hive -Clsid $clsid
                        $vfsDll = if ($dll) { _MsixRegPathToVfsRelative -RegPath $dll -WorkspacePath $workspace } else { $null }
                        $results.Add([pscustomobject]@{
                            Kind       = 'Property'
                            FileType   = $ext.ToLowerInvariant()
                            FtaName    = (($ext.TrimStart('.')) + 'property').ToLowerInvariant()
                            Clsid      = $clsid
                            DllPath    = $dll
                            VfsDllPath = $vfsDll
                            CanAutoFix = [bool]($vfsDll)
                        })
                    }
                } finally {
                    _MsixOfflineCloseKey -Key $propKey
                }
            }
        } finally {
            _MsixCloseOfflineHive -Hive $hive
        }

        $seen = @{}
        return @($results | Where-Object {
            $key = "$($_.Kind)|$($_.FileType)|$($_.Clsid)"
            if (-not $seen[$key]) { $seen[$key] = $true; $true } else { $false }
        })
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}
#endregion
#region COM server entries ---------------------------------------------------

function Get-MsixComServerEntry {
    <#
    .SYNOPSIS
        Scans the package's Registry.dat for COM server registrations
        (CLSID\*\InProcServer32 and CLSID\*\LocalServer32), 64-bit and 32-bit.

    .DESCRIPTION
        When elevated, loads the hive via reg.exe for full extraction: CLSIDs,
        server type, DLL path, VFS-relative path (if the DLL lives in the package),
        and ThreadingModel. Works without elevation: hive is mounted under HKCU.

        Returned objects:
          Clsid          '{XXXXXXXX-...}'
          ServerType     'InProc' | 'LocalServer' | 'Unknown'
          DllPath        absolute InProcServer32 / LocalServer32 path (elevated)
          VfsDllPath     package-relative VFS path if the DLL is in the package
          ThreadingModel e.g. 'Apartment' (InProc, elevated only)

        Surfaces the `ComServer` finding in Get-MsixHeuristicFinding. Entries
        with a resolved VfsDllPath feed the `AddComServer` stage of
        Invoke-MsixAutoFixFromAnalysis, which calls Add-MsixComServerExtension.

    .PARAMETER PackagePath
        The .msix file to inspect.

    .EXAMPLE
        # Find COM servers registered in the package's Registry.dat
        Get-MsixComServerEntry -PackagePath app.msix |
            Where-Object ServerType -eq 'InProc'

    .OUTPUTS
        [pscustomobject[]] with Clsid, ServerType, DllPath, VfsDllPath,
        ThreadingModel as documented above.
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'comsrv'
    $workspace = $ws.Path
    try {
        $datPath = Join-Path -Path $workspace -ChildPath 'Registry.dat'
        if (-not (Test-Path -LiteralPath $datPath)) { return @() }

        $results = [System.Collections.Generic.List[object]]::new()
        $clsidGuidRegex = '^\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}$'

        $hive = _MsixOpenOfflineHive -Path $datPath
        try {
            foreach ($branch in $script:MsixClsidBranches) {
                $branchKey = _MsixOfflineOpenKey -Parent $hive -SubKey $branch
                if ($branchKey -eq [IntPtr]::Zero) { continue }
                try {
                    foreach ($clsid in (_MsixOfflineEnumSubKeys -Key $branchKey)) {
                        if ($clsid -notmatch $clsidGuidRegex) { continue }

                        # InProcServer32 (DLL)
                        $ipBase = "$branch\$clsid\InProcServer32"
                        $dll    = _MsixOfflineGetValue -Parent $hive -SubKey $ipBase -Name ''
                        if ($dll) {
                            $thread = _MsixOfflineGetValue -Parent $hive -SubKey $ipBase -Name 'ThreadingModel'
                            $vfsDll = _MsixRegPathToVfsRelative -RegPath $dll -WorkspacePath $workspace
                            $results.Add([pscustomobject]@{
                                Clsid          = $clsid
                                ServerType     = 'InProc'
                                DllPath        = $dll
                                VfsDllPath     = $vfsDll
                                ThreadingModel = if ($thread) { $thread } else { 'Apartment' }
                            })
                        }

                        # LocalServer32 (EXE)
                        $lsCmd = _MsixOfflineGetValue -Parent $hive -SubKey "$branch\$clsid\LocalServer32" -Name ''
                        if ($lsCmd) {
                            $results.Add([pscustomobject]@{
                                Clsid          = $clsid
                                ServerType     = 'LocalServer'
                                DllPath        = $lsCmd
                                VfsDllPath     = $null
                                ThreadingModel = $null
                            })
                        }
                    }
                } finally {
                    _MsixOfflineCloseKey -Key $branchKey
                }
            }
        } finally {
            _MsixCloseOfflineHive -Hive $hive
        }

        # Deduplicate by CLSID + ServerType
        $seen = @{}
        return @($results | Where-Object {
            $key = "$($_.Clsid)|$($_.ServerType)"
            if (-not $seen[$key]) { $seen[$key] = $true; $true } else { $false }
        })
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}
#endregion
#region Application execution alias auto-suggest ---------------------------

function Get-MsixAliasCandidate {
    <#
    .SYNOPSIS
        Lists package executables that LOOK like good AppExecutionAlias
        candidates — top-level user-facing binaries, not vendored helpers.

    .DESCRIPTION
        Heuristic:
          - .exe under VFS\ProgramFiles* with a manifest entry pointing at it
          - skip msvcr*, vcredist*, setup*, install*, uninst*

        ONE candidate per alias name, not one per Application: an alias name
        may be declared only once per package, and Applications that share an
        executable (one per Start-menu shortcut, each with its own
        uap10:Parameters) would all suggest the same one. The candidate is the
        Application without uap10:Parameters, else the first; Applications that
        already have an alias are passed over. AlreadyHasAlias is also $true
        when another Application already declares that alias name.

        Feeds the `AppExecutionAlias` finding in Get-MsixHeuristicFinding.
        Pass the AppId values to Add-MsixAlias to register the suggestions.

    .PARAMETER PackagePath
        The .msix to scan (read-only).

    .EXAMPLE
        # Surface alias candidates and add the first one with Add-MsixAlias
        $cands = Get-MsixAliasCandidate -PackagePath app.msix |
            Where-Object { -not $_.AlreadyHasAlias }
        Add-MsixAlias -PackagePath app.msix `
            -AppIds $cands.AppId -SkipSigning

    .OUTPUTS
        [pscustomobject[]] each with AppId, Executable, SuggestAlias,
        AlreadyHasAlias, and SharedWith (the other Application Ids on the same
        alias name).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'alias'
    $workspace = $ws.Path
    try {
        [xml]$manifest = Get-MsixManifest -Path "$workspace\AppxManifest.xml"
        $apps          = @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ })

        $skipPatterns = @(
            '^msvcr','^msvcp','^vcruntime','^ucrtbase',
            '^vcredist','^setup','^install','^uninst',
            '^psf','^msix','^api-ms-win-'
        )

        $uap10Uri = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/10'
        $declared = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($node in @($manifest.SelectNodes("//*[local-name()='ExecutionAlias' and @Alias]"))) {
            [void]$declared.Add($node.GetAttribute('Alias'))
        }

        $rows = @(foreach ($app in $apps) {
            $exe = $app.Executable
            if (-not $exe) { continue }
            $leaf = ($exe.Split('\')[-1]).ToLower()
            $skip = $skipPatterns | Where-Object { $leaf -match $_ }
            if ($skip) { continue }

            [pscustomobject]@{
                AppId         = $app.Id
                Executable    = $exe
                Alias         = ($leaf -replace '\.exe$','') + '.exe'
                HasAlias      = [bool]($app.Extensions.Extension.AppExecutionAlias.ExecutionAlias)
                HasParameters = [bool]$app.GetAttribute('Parameters', $uap10Uri)
            }
        })

        # One candidate per alias name, in manifest order: the Application
        # without uap10:Parameters, else the first, among those that have no
        # alias yet.
        $groups = [ordered]@{}
        foreach ($row in $rows) {
            $key = $row.Alias.ToLowerInvariant()
            if (-not $groups.Contains($key)) { $groups[$key] = [System.Collections.Generic.List[object]]::new() }
            $groups[$key].Add($row)
        }
        foreach ($key in @($groups.Keys)) {
            $members = @($groups[$key])
            $open = @($members | Where-Object { -not $_.HasAlias })
            $pick = @(@($open | Where-Object { -not $_.HasParameters }) + $open + $members) | Select-Object -First 1
            [pscustomobject]@{
                AppId           = $pick.AppId
                Executable      = $pick.Executable
                SuggestAlias    = $pick.Alias
                AlreadyHasAlias = $pick.HasAlias -or $declared.Contains($pick.Alias)
                SharedWith      = @($members | Where-Object { -not [object]::ReferenceEquals($_, $pick) } | ForEach-Object { $_.AppId })
            }
        }
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}
#endregion
#region Static analysis adapter --------------------------------------------

function _MsixAddScannerError {
    <#
    .SYNOPSIS
        Records that a heuristic scanner threw, as BOTH a Warning log line and a
        low-severity 'ScannerError' finding, so an analysis that could not run a
        scanner is never mistaken for one that ran and found nothing (issue #140).

    .DESCRIPTION
        Get-MsixHeuristicFinding runs each read-only scanner in its own
        try/catch so one broken scanner can't abort the whole analysis. Before
        issue #140 the catch swallowed the failure at Debug level, which silently
        dropped an entire finding category when a scanner failed for an
        environmental reason (a missing DLL, an absent tool, or a denied path in
        a headless image). A report with a category missing then looked identical
        to a genuinely clean package. This helper makes the failure visible.
    #>
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings,
        [Parameter(Mandatory)][string]$Scanner,
        [Parameter(Mandatory)]$ErrorRecord
    )
    $msg = [string]$ErrorRecord
    Write-MsixLog -Level Warning -Message "Heuristic scanner '$Scanner' failed; its finding category was NOT analyzed: $msg"
    $Findings.Add([pscustomobject]@{
        Severity       = 'Warning'
        Category       = 'ScannerError'
        Symptom        = "The '$Scanner' scanner failed to run, so its finding category was NOT analyzed. This report may be missing findings that scanner would have produced."
        Recommendation = "Re-run the analysis where the scanner's dependency is available (see Evidence for the underlying error), or report it if the package is well-formed. This is a diagnostic about the analysis run, not a package defect."
        Evidence       = $msg
        AppId          = $null
    })
}

function _MsixAddOffregScannerError {
    <#
    .SYNOPSIS
        Catch-handler for the registry-derived scanners (issue #140). When
        offreg.dll IS available a failure is a genuine ScannerError; when it is
        NOT available the single OfflineRegistryUnavailable umbrella finding
        already covers every registry scanner, so this only Debug-logs to avoid
        emitting one redundant ScannerError per offreg scanner.
    #>
    [OutputType([void])]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][System.Collections.Generic.List[object]]$Findings,
        [Parameter(Mandatory)][string]$Scanner,
        [Parameter(Mandatory)]$ErrorRecord,
        [Parameter(Mandatory)][bool]$OffregAvailable
    )
    if ($OffregAvailable) {
        _MsixAddScannerError -Findings $Findings -Scanner $Scanner -ErrorRecord $ErrorRecord
    } else {
        Write-MsixLog -Level Debug -Message "Registry scanner '$Scanner' skipped: offreg.dll unavailable ($ErrorRecord)"
    }
}

function Get-MsixHeuristicFinding {
    <#
    .SYNOPSIS
        Runs every read-only heuristic analyzer against a package and
        returns merged findings. Used by Get-MsixStaticAnalysis to expand the
        report.
        .EXAMPLE
        # Run all heuristic scanners against a package
        Get-MsixHeuristicFinding -PackagePath app.msix

    #>
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$PackagePath)

    # A missing/unreadable package must fail, never return an empty finding set:
    # an empty set reads as "this package is clean". Get-Item without
    # -ErrorAction Stop emitted a non-terminating error and analysis continued
    # with nothing, so a typo'd path produced a perfectly clean-looking report.
    $null = Get-Item -LiteralPath $PackagePath -ErrorAction Stop

    $out = [System.Collections.Generic.List[object]]::new()

    # HONESTY: many findings below (ShellExt/ShellVerb, services, preview/property/
    # thumbnail handlers, uninstall keys, run keys, COM servers) come from parsing
    # the package's Registry.dat via offreg.dll. That DLL is absent from Windows
    # Server Core containers, where those scans would otherwise throw
    # DllNotFoundException and be swallowed at Debug level — silently dropping
    # shell extensions and their AddLegacyContextMenu fix. Surface it loudly so a
    # report that omits registry-derived findings is never mistaken for a clean one.
    $offregAvailable = _MsixTestOffregAvailable
    if (-not $offregAvailable) {
        $out.Add([pscustomobject]@{
            Severity       = 'Warning'
            Category       = 'OfflineRegistryUnavailable'
            Symptom        = 'offreg.dll (Offline Registry API) is unavailable on this host, so the package Registry.dat could not be parsed. Shell extensions / context menus, Windows services, preview/property/thumbnail handlers and uninstall-key artefacts were NOT analyzed, and any fixes they would have triggered (e.g. AddLegacyContextMenu) were skipped.'
            Recommendation = 'Run the analysis on Windows 10/11 (offreg.dll ships in System32), or provision offreg.dll into the environment. Windows Server Core containers lack it: COPY offreg.dll into C:\Windows\System32 in the image.'
            Evidence       = 'DllNotFound: offreg.dll'
            AppId          = $null
        })
    }

    # PERFORMANCE (#58): unpack the package ONCE here and hand the shared
    # workspace to every read-only scanner via -WorkspacePath, instead of each
    # scanner unpacking independently (~14 unpacks per analysis run before this).
    $toolsRoot = Get-MsixToolsRoot
    $fileinfo  = Get-Item -LiteralPath $PackagePath
    $shared    = New-MsixWorkspace -PackageName "$($fileinfo.BaseName)-scan"
    try {
        $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('unpack', '/p', $fileinfo.FullName, '/d', $shared, '/o')
        Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx unpack'

    # Uninstaller artefacts
    try {
        foreach ($u in Get-MsixUninstallerCandidate -PackagePath $PackagePath -WorkspacePath $shared) {
            $out.Add([pscustomobject]@{
                Severity = 'Warning'
                Category = 'UninstallerArtifact'
                Symptom  = "Looks like a leftover installer artefact: $($u.Name)"
                Recommendation = "Remove-MsixUninstallerArtifact -PackagePath '$PackagePath'"
                Evidence = $u.Path
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'UninstallerArtifact' -ErrorRecord $_ }

    # Auto-updater artefacts (binaries + scheduled-task XMLs)
    try {
        foreach ($u in Get-MsixUpdaterCandidate -PackagePath $PackagePath -WorkspacePath $shared) {
            $out.Add([pscustomobject]@{
                Severity = 'Info'
                Category = 'UpdaterArtifact'
                Symptom  = "Auto-updater detected: $($u.LeafName) ($($u.Kind))"
                Recommendation = "Remove-MsixUpdaterArtifact -PackagePath '$PackagePath'"
                Evidence = $u.RelativePath
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'UpdaterArtifact' -ErrorRecord $_ }

    # Windows service registry entries (now fixable via desktop6:Service).
    try {
        foreach ($svc in Get-MsixServiceEntry -PackagePath $PackagePath -WorkspacePath $shared) {
            $out.Add([pscustomobject]@{
                Severity       = if ($svc.CanAutoFix) { 'Warning' } else { 'Info' }
                Category       = 'ManifestFix:PackagedService'
                Symptom        = "Registry.dat declares Windows service '$($svc.Name)' ($($svc.ImagePath))."
                Recommendation = if ($svc.CanAutoFix) {
                    "Add-MsixService -PackagePath '$PackagePath' -Executable '$(_MsixEscapeSingleQuote $svc.VfsExecutable)' -Name '$(_MsixEscapeSingleQuote $svc.Name)' -StartupType $($svc.StartupType) -StartAccount $($svc.StartAccount)"
                } else {
                    "Review service '$($svc.Name)' manually: the executable or service account could not be mapped to an Add-MsixService declaration."
                }
                Evidence       = $svc.ImagePath
                AppId          = $null
                ServiceEntries = @($svc)
            })
        }
    } catch { _MsixAddOffregScannerError -Findings $out -Scanner 'PackagedService' -ErrorRecord $_ -OffregAvailable $offregAvailable }

    # Bundled-but-undeclared certificates (windows.certificates fix, issue #120).
    try {
        foreach ($cert in (Get-MsixPackageCertificateCandidate -PackagePath $PackagePath -WorkspacePath $shared |
                Where-Object { $_.CanAutoFix })) {
            $out.Add([pscustomobject]@{
                Severity       = 'Info'
                Category       = 'ManifestFix:PackageCertificate'
                Symptom        = "Package ships certificate '$($cert.FileName)' but never installs it (the capture's certutil/installer step does not run under MSIX)."
                Recommendation = "Add-MsixPackageCertificate -PackagePath '$PackagePath' -CertificatePath '$(_MsixEscapeSingleQuote $cert.RelativePath)' -StoreName <Root|CA|TrustedPeople|TrustedPublisher>  (or pass -DeclarePackageCertificates to Invoke-MsixAutoFixFromAnalysis)"
                Evidence       = $cert.RelativePath
                AppId          = $null
                CertificateEntries = @($cert)
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'PackageCertificate' -ErrorRecord $_ }

    # Bundled runtimes (JRE/.NET/Python) - dedupe candidates (issue #130).
    try {
        foreach ($rt in (Get-MsixBundledRuntime -PackagePath $PackagePath -WorkspacePath $shared)) {
            $dedupeNote = 'autofix: pass -DeduplicateBundledRuntime + the framework identity to Invoke-MsixAutoFixFromAnalysis'
            if (-not $rt.CanAutoFix) { $dedupeNote = "no autofix: $($rt.Blocker)" }
            $preset = if ($rt.Kind -eq 'Python') { 'None' } else { $rt.Kind }
            $out.Add([pscustomobject]@{
                Severity       = 'Info'
                Category       = 'BundledRuntime'
                Symptom        = "Package bundles a private $($rt.Kind) runtime ($($rt.SizeMB) MB at $($rt.RuntimeRoot)) - its own servicing point on every update."
                Recommendation = "Package the runtime ONCE with New-MsixFrameworkPackage, then wire this app to it: Add-MsixRuntimeDependency -PackagePath '$PackagePath' -FrameworkName <name> -FrameworkMinVersion <ver> -FrameworkPublisher <publisher> -Runtime $preset  ($dedupeNote)"
                Evidence       = $rt.RuntimeRoot
                AppId          = $null
                RuntimeEntries = @($rt)
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'BundledRuntime' -ErrorRecord $_ }

    # Plugin / extension-point directories. The app may not write there, unless
    # the manifest has uap10:InstalledLocationVirtualization (Windows 10 2004 and
    # later); then there is nothing left to fix. For older builds there is PSF
    # FileRedirection (-LegacyPluginFix on Invoke-MsixAutoFixFromAnalysis).
    try {
        $pluginDirs = @()
        if (-not (_MsixTestInstalledLocationVirtualization -Manifest (Get-MsixManifest -Path $shared))) {
            $pluginDirs = @(Get-MsixPluginExtensionPoint -PackagePath $PackagePath -WorkspacePath $shared)
        }
        foreach ($p in $pluginDirs) {
            $out.Add([pscustomobject]@{
                Severity = 'Info'
                Category = 'PluginDirectory'
                Symptom  = "Likely runtime extension folder: $($p.Name) ($($p.FileCount) entries)"
                Recommendation = "Set-MsixInstalledLocationVirtualization -PackagePath '$PackagePath'  (Windows 10 2004 and later)  OR  Add-MsixPsfV2 -Fixups (New-MsixPsfFileRedirectionConfig -Base '$(_MsixEscapeSingleQuote ($p.RelativePath -replace '\\','/'))' -Patterns '.*')  (older builds; a DLL that the app saves there does not load)"
                Evidence = $p.RelativePath
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'PluginDirectory' -ErrorRecord $_ }

    # Run keys (offreg-dependent; previously unwrapped, so on a host without
    # offreg.dll it threw DllNotFoundException and aborted the WHOLE analysis).
    try {
        foreach ($r in Get-MsixRunKeyEntry -PackagePath $PackagePath -WorkspacePath $shared) {
            $out.Add([pscustomobject]@{
                Severity = 'Info'
                Category = 'RunKey'
                Symptom  = "Package's $($r.Hive) ships an autostart Run entry."
                Recommendation = "Use a PSF startScript or an HKCU Run entry instead — packaged HKLM Run keys do not fire."
                Evidence = $r.Match
                AppId    = $null
            })
        }
    } catch { _MsixAddOffregScannerError -Findings $out -Scanner 'RunKey' -ErrorRecord $_ -OffregAvailable $offregAvailable }

    # Alias suggestions
    try {
        foreach ($a in Get-MsixAliasCandidate -PackagePath $PackagePath -WorkspacePath $shared) {
            if ($a.AlreadyHasAlias) { continue }
            $out.Add([pscustomobject]@{
                Severity = 'Info'
                Category = 'AppExecutionAlias'
                Symptom  = "$($a.AppId) has no AppExecutionAlias."
                Recommendation = "Add-MsixAlias -PackagePath '$PackagePath' -AppIds '$(_MsixEscapeSingleQuote $a.AppId)' (suggested alias: $($a.SuggestAlias))"
                Evidence = $a.Executable
                AppId    = $a.AppId
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'AppExecutionAlias' -ErrorRecord $_ }

    # VC runtime missing
    try {
        $vc = Get-MsixVcRuntimeReference -PackagePath $PackagePath -WorkspacePath $shared
        if ($vc.Missing) {
            $out.Add([pscustomobject]@{
                Severity = 'Warning'
                Category = 'VcRuntime'
                Symptom  = "References VC runtime DLLs that are not bundled where the importing programs look for them: $($vc.Missing -join ', ')"
                Recommendation = "Add-MsixVcRuntimeBundle -PackagePath '$PackagePath' -SourceFolder <vs-redist-folder>"
                Evidence = $vc.Missing -join ', '
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'VcRuntime' -ErrorRecord $_ }

    # ── Fonts inside the package (suggest uap4:SharedFonts) ────────────────
    try {
        $fonts = Get-MsixFontCandidate -PackagePath $PackagePath -WorkspacePath $shared
        if ($fonts) {
            $out.Add([pscustomobject]@{
                Severity = 'Info'
                Category = 'ManifestFix:SharedFonts'
                Symptom  = "Package ships $($fonts.Count) font file(s) but doesn't register them via uap4:SharedFonts."
                Recommendation = "Add-MsixFontExtension -PackagePath '$PackagePath' -FontPaths (Get-MsixFontCandidate -PackagePath '$PackagePath' | Select-Object -ExpandProperty Path)"
                Evidence = ($fonts | Select-Object -First 5 -ExpandProperty Name) -join ', '
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'SharedFonts' -ErrorRecord $_ }

    # ── Desktop shortcuts inside the package (suggest removal) ──────────────
    try {
        $sc = Get-MsixDesktopShortcutCandidate -PackagePath $PackagePath -WorkspacePath $shared
        if ($sc) {
            $out.Add([pscustomobject]@{
                Severity = 'Warning'
                Category = 'DesktopShortcuts'
                Symptom  = "Package ships $($sc.Count) .lnk file(s) under VFS\Common Desktop / VFS\Desktop."
                Recommendation = "Remove-MsixDesktopShortcut -PackagePath '$PackagePath'"
                Evidence = ($sc | Select-Object -First 3 -ExpandProperty Name) -join ', '
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'DesktopShortcuts' -ErrorRecord $_ }

    # ── Capability hints from PE imports (suggest Add-MsixCapability) ───────
    try {
        $caps = Get-MsixCapabilityHint -PackagePath $PackagePath -WorkspacePath $shared
        if ($caps) {
            $out.Add([pscustomobject]@{
                Severity = 'Info'
                Category = 'CapabilityHints'
                Symptom  = "PE imports suggest the app may need: $($caps -join ', ')"
                Recommendation = "Add-MsixCapability -PackagePath '$PackagePath' -Names $($caps -join ',')  (validate with Application Capability Profiler first)"
                Evidence = $caps -join ', '
                AppId    = $null
            })
        }
    } catch { _MsixAddScannerError -Findings $out -Scanner 'CapabilityHints' -ErrorRecord $_ }

    # ── Uninstall registry leftovers ────────────────────────────────────────
    try {
        $uninst = Get-MsixUninstallRegistryEntry -PackagePath $PackagePath -WorkspacePath $shared
        if ($uninst) {
            $out.Add([pscustomobject]@{
                Severity = 'Warning'
                Category = 'UninstallRegistry'
                Symptom  = "Package's Registry.dat has $($uninst.Count) Uninstall\* leftover key(s)."
                Recommendation = "Remove-MsixUninstallerArtifact -PackagePath '$PackagePath'  (strips Uninstall\* keys from Registry.dat via offreg; no elevation required)"
                Evidence = ($uninst | Select-Object -First 3 -ExpandProperty DisplayName) -join ', '
                AppId    = $null
            })
        }
    } catch { _MsixAddOffregScannerError -Findings $out -Scanner 'UninstallRegistry' -ErrorRecord $_ -OffregAvailable $offregAvailable }

    # ── Shell context-menu entries invisible outside the MSIX container ───────
    try {
        $shellMenus    = Get-MsixShellContextMenuEntry -PackagePath $PackagePath -WorkspacePath $shared
        $verbEntries   = @($shellMenus | Where-Object Type -eq 'ShellVerb')
        $shellextEntries = @($shellMenus | Where-Object Type -eq 'ShellExt')

        if ($verbEntries) {
            $out.Add([pscustomobject]@{
                Severity       = 'Warning'
                Category       = 'ShellVerb'
                Symptom        = "Registry.dat declares $($verbEntries.Count) shell verb(s) ($($verbEntries.VerbName -join ', ')) that are invisible in File Explorer outside the MSIX container."
                Recommendation = "Plain command shell verbs require a COM surrogate to surface in File Explorer under MSIX. Convert the command to a COM in-process server, then call: Add-MsixLegacyContextMenu -PackagePath '$PackagePath' -ShellExtDll <VFS-dll> -Clsid <new-guid> -DisplayName '<verb>' -FileTypes '*'  (desktop9:fileExplorerClassicContextMenuHandler). Note: Add-MsixShellVerbExtension generates uap3:SupportedVerbs which is for Open-With file-type associations, NOT for context menu entries."
                Evidence       = ($verbEntries | ForEach-Object { "$($_.Target)\shell\$($_.VerbName)" }) -join '; '
                AppId          = $null
                ShellEntries   = $verbEntries
            })
        }

        if ($shellextEntries) {
            $out.Add([pscustomobject]@{
                Severity       = 'Error'
                Category       = 'ShellExt'
                Symptom        = "Registry.dat declares $($shellextEntries.Count) in-process shell handler(s) ($($shellextEntries.HandlerName -join ', ')) that will not load under MSIX. Includes both shellex\ContextMenuHandlers and shell verb keys with ExplorerCommandHandler (COM-delegating verbs)."
                Recommendation = "Add-MsixLegacyContextMenu -PackagePath '$PackagePath' -ShellExtDll <VFS-relative-dll> -Clsid <clsid> -DisplayName <name>  (Win11 21H2+: desktop9:fileExplorerClassicContextMenuHandler + com:SurrogateServer)"
                Evidence       = ($shellextEntries | ForEach-Object {
                    $regPath = if ($_.Clsid -and ($_.DllPath -or $_.VfsDllPath)) {
                        # ExplorerCommandHandler verb or shellex entry with resolved CLSID
                        "$($_.Target)\shell\$($_.HandlerName) [ExplorerCommandHandler=$($_.Clsid)]$(if ($_.VfsDllPath) { " -> $($_.VfsDllPath)" })"
                    } else {
                        "$($_.Target)\shellex\ContextMenuHandlers\$($_.HandlerName)$(if ($_.Clsid) { " [$($_.Clsid)]" })"
                    }
                    $regPath
                }) -join '; '
                AppId          = $null
                ShellEntries   = $shellextEntries
            })
        }
    } catch {
        _MsixAddOffregScannerError -Findings $out -Scanner 'ShellContextMenu' -ErrorRecord $_ -OffregAvailable $offregAvailable
    }

    # ── Shell preview/property/thumbnail handlers ───────────────────────────
    try {
        $shellHandlers = @(Get-MsixShellHandlerEntry -PackagePath $PackagePath -WorkspacePath $shared)
        $fixableShellHandlers = @($shellHandlers | Where-Object CanAutoFix)
        # Handlers whose DLL is not in the package are carried along (not
        # auto-fixable) so the auto-fix stage can skip each one with a warning
        # instead of the entry silently disappearing.
        $unresolvedShellHandlers = @($shellHandlers | Where-Object { -not $_.CanAutoFix })
        if ($fixableShellHandlers -or $unresolvedShellHandlers) {
            $symptom = "Registry.dat declares $($fixableShellHandlers.Count) preview/property/thumbnail shell handler(s) that should be represented in the manifest."
            if ($unresolvedShellHandlers) {
                $symptom += " $($unresolvedShellHandlers.Count) more name a DLL that is not in the package and cannot be declared."
            }
            $out.Add([pscustomobject]@{
                Severity             = 'Warning'
                Category             = 'ManifestFix:ShellHandlerExtension'
                Symptom              = $symptom
                Recommendation       = "Add-MsixShellHandlerExtension -PackagePath '$PackagePath' -Kind <Preview|Property|Thumbnail> -Clsid <clsid> -Dll <VFS-relative-dll> -FileTypes <extensions>"
                Evidence             = (@($fixableShellHandlers) + @($unresolvedShellHandlers) | ForEach-Object { "$($_.Kind):$($_.FileType)=$($_.Clsid)" }) -join '; '
                AppId                = $null
                ShellHandlerEntries  = $fixableShellHandlers
                UnresolvedShellHandlerEntries = $unresolvedShellHandlers
            })
        }
    } catch {
        _MsixAddOffregScannerError -Findings $out -Scanner 'ShellHandler' -ErrorRecord $_ -OffregAvailable $offregAvailable
    }

    # ── COM server registrations in Registry.dat ──────────────────────────────
    try {
        $comEntries = Get-MsixComServerEntry -PackagePath $PackagePath -WorkspacePath $shared
        # Only surface InProc servers with a resolvable VFS DLL (package-bundled);
        # LocalServer and Unknown-type entries can't be auto-fixed and produce noise.
        $inprocPkg  = @($comEntries | Where-Object { $_.ServerType -eq 'InProc' -and $_.VfsDllPath })
        if ($inprocPkg) {
            $out.Add([pscustomobject]@{
                Severity       = 'Info'
                Category       = 'ComServer'
                Symptom        = "Registry.dat registers $($inprocPkg.Count) in-process COM server(s) with DLLs inside the package. A 64-bit program in the package finds the classes in Classes\CLSID, a 32-bit program those in Classes\WOW6432Node\CLSID (in an x86 package both); a class in another key works only when the manifest declares it. A program outside the package cannot use them, declared or not."
                # -join, NOT Join-String: Join-String is PS6+ and does not exist
                # on Windows PowerShell 5.1. It threw CommandNotFoundException,
                # which this block's catch converted into a generic ScannerError -
                # silently replacing the real ComServer finding on 5.1 (issue #146).
                Recommendation = "Add-MsixComServerExtension -PackagePath '$PackagePath' -Servers @($((@($inprocPkg | ForEach-Object { "@{ Clsid='$(_MsixEscapeSingleQuote $_.Clsid)'; VfsDllPath='$(_MsixEscapeSingleQuote $_.VfsDllPath)'; ThreadingModel='$(_MsixEscapeSingleQuote $_.ThreadingModel)' }" }) | Select-Object -First 2) -join ', '))"
                Evidence       = ($inprocPkg | ForEach-Object { "$($_.Clsid) → $($_.VfsDllPath)" }) -join '; '
                AppId          = $null
                ComEntries     = $inprocPkg
            })
        }
    } catch {
        _MsixAddOffregScannerError -Findings $out -Scanner 'ComServer' -ErrorRecord $_ -OffregAvailable $offregAvailable
    }

    # ── Nested installer packages inside the package ─────────────────────────
    try {
        $nested = @(Get-MsixNestedPackageCandidate -PackagePath $PackagePath -WorkspacePath $shared)
        if ($nested) {
            $out.Add([pscustomobject]@{
                Severity       = 'Warning'
                Category       = 'NestedPackage'
                Symptom        = "Package contains $($nested.Count) nested installer package(s) that cannot be installed from within the MSIX container."
                Recommendation = 'Remove these files and deploy the nested packages separately (Intune / SCCM staging, or a startScript wrapper that calls winget / msiexec on a staged copy).'
                Evidence       = ($nested | Select-Object -First 3 -ExpandProperty Name) -join ', '
                AppId          = $null
                NestedPackages = $nested
            })
        }
    } catch {
        _MsixAddScannerError -Findings $out -Scanner 'NestedPackage' -ErrorRecord $_
    }

    # ── Manifest-level findings (alternatives to PSF) ───────────────────────
    # Reuses the shared workspace unpacked above (no separate unpack).
    try {
        $manifestFile = Join-Path -Path $shared -ChildPath 'AppxManifest.xml'
        if (Test-Path -LiteralPath $manifestFile) {
                [xml]$mf = Get-MsixManifest -Path $manifestFile
                # A package with no <Extensions> element makes $mf.Package.Extensions
                # $null, and @($null.Extension) yields an array holding a single
                # $null. Iterating that and calling .SelectSingleNode on the $null
                # NRE'd and aborted this whole block (dropping every manifest-fix
                # finding) for the very common no-package-Extensions case. Strip nulls.
                $exts    = @($mf.Package.Extensions.Extension | Where-Object { $null -ne $_ })
                $appExts = @($mf.Package.Applications.Application.Extensions.Extension | Where-Object { $null -ne $_ })

                # LoaderSearchPathOverride can be at Package-level OR Application-level
                # (the function was moved to Application-level; check both for idempotency).
                $hasLoaderOv = $false
                foreach ($e in (@($exts) + @($appExts))) {
                    if ($e.SelectSingleNode('*[local-name()="LoaderSearchPathOverride"]')) {
                        $hasLoaderOv = $true; break
                    }
                }

                # No write-virtualization findings here: denied writes are known
                # only from traces, and Get-MsixCompatibilityReport turns those
                # into SuggestedManifestFixes. (An uninstaller left in the
                # package says nothing about where the app writes.)

                # HKLM Run keys but no startupTask extension
                $hasStartupTask = $false
                foreach ($e in $appExts) {
                    if ($e.Category -eq 'windows.startupTask') { $hasStartupTask = $true; break }
                }
                $hasRunKeys = $out | Where-Object Category -eq 'RunKey'
                if ($hasRunKeys -and -not $hasStartupTask) {
                    $out.Add([pscustomobject]@{
                        Severity = 'Info'
                        Category = 'ManifestFix:StartupTask'
                        Symptom  = 'Package contains autostart Run keys but declares no windows.startupTask.'
                        Recommendation = "Add-MsixStartupTask -PackagePath '$PackagePath' -AppId <app> -TaskId <id> -DisplayName <name>"
                        Evidence = 'Run-key entries in Registry.dat / User.dat'
                        AppId    = $null
                    })
                }

                # DLL load failures suggest LoaderSearchPathOverride
                $dllFindings = $out | Where-Object Category -eq 'DynamicLibraryFixup'
                if ($dllFindings -and -not $hasLoaderOv) {
                    $out.Add([pscustomobject]@{
                        Severity = 'Info'
                        Category = 'ManifestFix:LoaderSearchPathOverride'
                        Symptom  = 'DLL load failures reported but no uap6:LoaderSearchPathOverride is set.'
                        Recommendation = "Add-MsixLoaderSearchPathOverride -PackagePath '$PackagePath' -Paths 'VFS/ProgramFilesX64/<App>/lib'  (manifest alternative to DynamicLibraryFixup)"
                        Evidence = 'LoadLibrary failure(s) in trace output'
                        AppId    = $null
                    })
                }

                # Suppress ShellExt finding if the manifest already declares desktop9 COM handlers.
                # desktop9 extensions are at Application-level ($appExts); check both levels for safety.
                $hasLegacyCtxMenu = (@($exts) + @($appExts)) | Where-Object {
                    $_.Category -in @('windows.fileExplorerClassicContextMenuHandler','windows.fileExplorerClassicDragDropContextMenuHandler')
                }
                if ($hasLegacyCtxMenu) {
                    $toRemove = @($out | Where-Object Category -eq 'ShellExt')
                    foreach ($rem in $toRemove) { [void]$out.Remove($rem) }
                }

                # Suppress ShellVerb finding if the manifest already declares FTA or IExplorerCommand menus
                $hasFta            = $appExts | Where-Object { $_.Category -eq 'windows.fileTypeAssociation' }
                $hasModernCtxMenu  = $appExts | Where-Object { $_.Category -eq 'windows.fileExplorerContextMenus' }
                if ($hasFta -or $hasModernCtxMenu) {
                    $toRemove = @($out | Where-Object Category -eq 'ShellVerb')
                    foreach ($rem in $toRemove) { [void]$out.Remove($rem) }
                }

                # Suppress ComServer finding if all CLSIDs are already declared in the manifest
                $comFinding = @($out | Where-Object Category -eq 'ComServer')
                if ($comFinding) {
                    # The manifest writes a class id without the braces the registry uses.
                    $declaredClsids = @($mf.SelectNodes("//*[local-name()='Class']/@Id") | ForEach-Object { $_.Value.Trim('{', '}') })
                    $stillMissing   = @($comFinding[0].ComEntries | Where-Object { ([string]$_.Clsid).Trim('{', '}') -notin $declaredClsids })
                    if (-not $stillMissing) {
                        [void]$out.Remove($comFinding[0])
                    } elseif ($stillMissing.Count -lt $comFinding[0].ComEntries.Count) {
                        # Partial: update the finding to only the missing ones
                        $comFinding[0].ComEntries = $stillMissing
                    }
                }

                # Suppress service findings already represented by desktop6:Service.
                $declaredServices = @($mf.SelectNodes("//*[local-name()='Service']/@Name") | ForEach-Object { $_.Value })
                foreach ($svcFinding in @($out | Where-Object Category -eq 'ManifestFix:PackagedService')) {
                    $svcEntries = @($svcFinding.ServiceEntries)
                    if ($svcEntries -and -not (@($svcEntries | Where-Object { $_.Name -notin $declaredServices }))) {
                        [void]$out.Remove($svcFinding)
                    }
                }

                # Suppress shell-handler findings already represented on an FTA.
                $shellHandlerFinding = @($out | Where-Object Category -eq 'ManifestFix:ShellHandlerExtension') | Select-Object -First 1
                if ($shellHandlerFinding) {
                    $declaredHandlerClsids = @(
                        $mf.SelectNodes("//*[local-name()='DesktopPreviewHandler' or local-name()='DesktopPropertyHandler' or local-name()='ThumbnailHandler']/@Clsid") |
                            ForEach-Object { $_.Value }
                    )
                    $declaredBare = @($declaredHandlerClsids | ForEach-Object { ([string]$_).Trim('{}').ToLowerInvariant() })
                    $stillMissingHandlers = @($shellHandlerFinding.ShellHandlerEntries | Where-Object {
                        ($_.Clsid.Trim('{}').ToLowerInvariant()) -notin $declaredBare
                    })
                    $stillUnresolved = @($shellHandlerFinding.UnresolvedShellHandlerEntries | Where-Object {
                        $_ -and ($_.Clsid.Trim('{}').ToLowerInvariant()) -notin $declaredBare
                    })
                    $shellHandlerFinding.UnresolvedShellHandlerEntries = $stillUnresolved
                    if (-not $stillMissingHandlers -and -not $stillUnresolved) {
                        [void]$out.Remove($shellHandlerFinding)
                    } elseif ($stillMissingHandlers.Count -lt @($shellHandlerFinding.ShellHandlerEntries).Count) {
                        $shellHandlerFinding.ShellHandlerEntries = $stillMissingHandlers
                    }
                }
        }
    } catch {
        _MsixAddScannerError -Findings $out -Scanner 'ManifestFix' -ErrorRecord $_
    }

    } finally {
        # The single shared workspace is always cleaned up here.
        _MsixRemoveScratch -Path $shared
    }

    return $out
}
#endregion


# ---------------------------------------------------------------------------
# Plural-noun back-compat aliases (issue #38: preserved across the heuristics
# file split — every alias defined in the pre-split MSIX.Heuristics.ps1 still
# resolves to the same singular cmdlet).
# ---------------------------------------------------------------------------
Set-Alias Get-MsixUninstallerCandidates    Get-MsixUninstallerCandidate
Set-Alias Get-MsixUninstallRegistryEntries Get-MsixUninstallRegistryEntry
Set-Alias Get-MsixUpdaterCandidates        Get-MsixUpdaterCandidate
Set-Alias Get-MsixRunKeyEntries            Get-MsixRunKeyEntry
Set-Alias Get-MsixShellContextMenuEntries  Get-MsixShellContextMenuEntry
Set-Alias Get-MsixServiceEntries           Get-MsixServiceEntry
Set-Alias Get-MsixPackageCertificateCandidates Get-MsixPackageCertificateCandidate
Set-Alias Get-MsixBundledRuntimes          Get-MsixBundledRuntime
Set-Alias Get-MsixShellHandlerEntries      Get-MsixShellHandlerEntry
Set-Alias Get-MsixComServerEntries         Get-MsixComServerEntry
Set-Alias Get-MsixAliasCandidates          Get-MsixAliasCandidate
Set-Alias Get-MsixHeuristicFindings        Get-MsixHeuristicFinding

#region Package certificate candidates (issue #120) --------------------------

function Get-MsixPackageCertificateCandidate {
    <#
    .SYNOPSIS
        Finds certificate files (.cer/.crt) shipped in the package payload that
        are not yet declared via the windows.certificates extension.

    .DESCRIPTION
        Vendor captures often carry an internal-CA or self-signed certificate
        the app expects in a machine store - the installer used to certutil it
        in, which an MSIX cannot do. The MSIX-native fix is the
        windows.certificates package extension (Add-MsixPackageCertificate),
        which installs the cert into a per-package store on deploy and removes
        it on uninstall.

    .PARAMETER PackagePath
        The .msix file to inspect.

    .PARAMETER WorkspacePath
        Optional already-unpacked workspace to reuse (analysis pipelines).

    .OUTPUTS
        [pscustomobject[]] with RelativePath, FileName, SizeBytes,
        AlreadyDeclared, CanAutoFix.
    .EXAMPLE
        # Certificates the package ships but never installs
        Get-MsixPackageCertificateCandidate -PackagePath app.msix

    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'pkgcerts'
    # Normalize to the long-form path: an 8.3 short segment (SANDER~1) in the
    # workspace path makes the relative-path Substring offset wrong against
    # the long-form FullName values Get-ChildItem returns.
    $workspace = (Get-Item -LiteralPath $ws.Path).FullName
    try {
        $declared = @()
        $manifestPath = Join-Path -Path $workspace -ChildPath 'AppxManifest.xml'
        if (Test-Path -LiteralPath $manifestPath) {
            [xml]$manifest = Get-MsixManifest -Path $manifestPath
            $declared = @($manifest.SelectNodes("//*[local-name()='Certificate']") |
                ForEach-Object { $_.GetAttribute('Content') } | Where-Object { $_ })
        }

        $results = foreach ($file in (Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Extension -in '.cer', '.crt' })) {
            $rel = $file.FullName.Substring($workspace.Length + 1)
            $isDeclared = $declared -contains $rel
            [pscustomobject]@{
                RelativePath    = $rel
                FileName        = $file.Name
                SizeBytes       = $file.Length
                AlreadyDeclared = $isDeclared
                CanAutoFix      = -not $isDeclared
            }
        }
        return @($results)
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}

#endregion


#region Bundled runtime candidates (issue #130) ------------------------------

function _MsixTestRuntimeFile {
    <#
    Whether one file below a bundled runtime's folder is part of that runtime.
    -Path is the path below the folder. Deduplication deletes the whole folder,
    so anything not recognised here counts as the app's own file and keeps the
    runtime out of the automatic fix: a runtime that stays is only a size
    problem, a deleted app file breaks the app.
    #>
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [ValidateSet('Java', 'DotNet', 'Python')] [string]$Kind,
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$FullName,
        [string]$JavaProduct
    )
    $crt = '(api-ms-win-|concrt|msvcp|msvcr|ucrtbase|vccorlib|vcruntime)[^\\]*\.dll$'
    switch ($Kind) {
        'DotNet' {
            # The layout of a .NET installation (DOTNET_ROOT).
            return $Path -match '^(dotnet\.exe|dnx\.cmd|(LICENSE|ThirdPartyNotices)\.txt|shared\\eula\.(rtf|txt)|host\\fxr\\[^\\]+\\hostfxr\.dll)$|^(shared\\Microsoft\.[^\\]+|swidtag|sdk|sdk-manifests|packs|templates|template-packs|metadata|library-packs)\\'
        }
        'Python' {
            if ($Path -match '^Lib\\site-packages\\(.+)$') {
                # Any other package here is a library the app brought along.
                return $Matches[1] -match '^(README\.txt|distutils-precedence\.pth)$|^(pip|setuptools|wheel|pkg_resources|_distutils_hack|__pycache__)(-[^\\]+)?\\'
            }
            if ($Path -match '^(DLLs|Doc|include|Lib|libs|tcl|Tools)\\') { return $true }
            if ($Path -match '^python3\d*\._pth$') {
                # An embedded Python finds the app's modules through this file.
                $extra = @(Get-Content -LiteralPath $FullName -ErrorAction SilentlyContinue |
                    Where-Object { $_.Trim() -and $_.Trim() -notmatch '^(#.*|\.|import site|python3\d*\.zip|DLLs|Lib|Lib\\site-packages)$' })
                return $extra.Count -eq 0
            }
            return $Path -match "^$crt" -or
                $Path -match '^(pythonw?\.exe|python3?\d*\.(dll|zip|cat|pdb)|(LICENSE|NEWS|README)(\.txt)?|(libcrypto|libssl|libffi)[^\\]*\.dll|(sqlite3|tcl86t|tk86t|zlib1)\.dll|Scripts\\(pip|easy_install|wheel)[^\\]*\.exe)$' -or
                $Path -match '^(_(asyncio|bz2|ctypes|decimal|elementtree|hashlib|interp\w+|lzma|msi|multiprocessing|overlapped|queue|remote_debugging|socket|sqlite3|ssl|tkinter|uuid|wmi|zoneinfo|zstd)|pyexpat|select|unicodedata|winsound)\.pyd$'
        }
        'Java' {
            $rel = $Path -replace '^jre\\', ''       # a JDK 8 holds its JRE in jre\
            if ($rel -eq 'release') {
                # A jlink image can hold the app's own modules in lib\modules.
                $modules = [regex]::Match([string](Get-Content -LiteralPath $FullName -Raw -ErrorAction SilentlyContinue), '(?m)^MODULES="([^"]*)"').Groups[1].Value
                return -not @($modules -split '\s+' | Where-Object { $_ -and $_ -notmatch '^(java|javafx|jdk|oracle|openj9)\.' }).Count
            }
            if ($rel -match '^((COPYRIGHT|LICENSE|README|NOTICE|ASSEMBLY_EXCEPTION|ADDITIONAL_LICENSE_INFO|THIRDPARTYLICENSEREADME[^\\]*|Welcome)(\.(txt|html|md))?|(javafx-)?src\.zip)$') { return $true }
            if ($rel -match '^(legal\\.+|include\\.+\.h|jmods\\[^\\]+\.jmod|lib\\deploy\\ffjcext\.zip|lib\\src\.zip)$') { return $true }
            if ($rel -match '^(bin|lib)\\.+\.(exe|dll)$') {
                # Java's own programs and DLLs name the same product as java.exe.
                return ((Split-Path -Path $rel -Leaf) -match "^$crt") -or
                    ([string][Diagnostics.FileVersionInfo]::GetVersionInfo($FullName).ProductName -eq $JavaProduct)
            }
            if ($rel -match '^bin\\') { return $rel -match '^bin\\([^\\]+\\)?(classes[^\\]*\.jsa|Xusage\.txt|[^\\]+\.(pdb|map|diz))$' }
            if ($rel -match '^lib\\.+\.jar$') {
                return $rel -match '^lib\\(alt-rt|ant-javafx|charsets|deploy|dt|javafx-mx|javaws|jce|jconsole|jfr|jfxswt|jrt-fs|jsse|management-agent|packager|plugin|resources|rt|sa-jdi|sunrsasign|tools)\.jar$' -or
                    $rel -match '^lib\\ext\\(access-bridge(-32|-64)?|cldrdata|dnsns|jaccess|jfxrt|localedata|nashorn|openjsse|sunec|sunjce_provider|sunmscapi|sunpkcs11|zipfs)\.jar$' -or
                    $rel -match '^lib\\security\\(policy\\(un)?limited\\)?(US_export|local)_policy\.jar$'
            }
            # Settings, fonts, time zones, certificates; files without an extension (modules, classlist, cacerts).
            return $rel -match '^(lib|conf)\\([^\\]+\\)*([^\\.]+|[^\\]+\.(access|bfc|cfg|certs|conf|dat|data|dir|gif|html|ico|idl|ja|jfc|jsa|lib|libraries|otf|pf|png|policy|properties|security|src|sym|template|ttf|txt))$'
        }
    }
    return $false
}

function Get-MsixBundledRuntime {
    <#
    .SYNOPSIS
        Detects full runtimes (JRE/JDK, private .NET, Python) bundled inside a
        package payload - candidates for deduplication into a shared framework
        package (New-MsixFrameworkPackage + Add-MsixRuntimeDependency).

    .DESCRIPTION
        Each bundled copy bloats the package and becomes its own servicing
        point when the runtime needs patching. The MSIX-native alternative is
        ONE framework package that any number of apps depend on.

        Detection is trait-based (never app-specific):
          Java   - a bin\java.exe anywhere in the payload; the runtime root is
                   the folder containing bin\.
          DotNet - hostfxr.dll (a privately deployed .NET host).
          Python - python3*.dll next to a python.exe.

        CanAutoFix is $true only when the runtime folder holds nothing but the
        runtime, because deduplication deletes that whole folder. It is $false,
        with the reason in Blocker, for a self-contained .NET app (the runtime
        and the app share one folder), for a runtime that is the package root,
        for one that holds the program an Application starts, and for one with
        other files in it (OtherFiles lists the first ten). It is $false for
        every Python too: an app starts its private Python by path, and nothing
        in the package can point it to the copy in a framework package.

    .PARAMETER PackagePath
        The .msix file to inspect.

    .PARAMETER WorkspacePath
        Optional already-unpacked workspace to reuse (analysis pipelines).

    .OUTPUTS
        [pscustomobject[]] with Kind, RuntimeRoot (package-relative, '.' for
        the package root), Evidence, SizeMB, CanAutoFix, Blocker, OtherFiles.
    .EXAMPLE
        # Is this app hauling its own Java?
        Get-MsixBundledRuntime -PackagePath app.msix

    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)][string]$PackagePath,
        [string]$WorkspacePath
    )

    $ws = _MsixResolveScanWorkspace -PackagePath $PackagePath -WorkspacePath $WorkspacePath -Label 'runtimes'
    $workspace = (Get-Item -LiteralPath $ws.Path).FullName
    try {
        $payload = @(Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue)

        # The programs the package starts, behind a PSF launcher too.
        $programs = @()
        $manifestPath = Join-Path -Path $workspace -ChildPath 'AppxManifest.xml'
        if (Test-Path -LiteralPath $manifestPath) {
            [xml]$manifest = Get-MsixManifest -Path $manifestPath
            $programs = @($manifest.SelectNodes("/*[local-name()='Package']/*[local-name()='Applications']/*[local-name()='Application']") |
                ForEach-Object { _MsixGetApplicationProgram -Workspace $workspace -Application $_ } |
                Where-Object { $_ })
        }

        $seenRoots = @{}
        $results = foreach ($file in $payload) {
            $kind = $null
            $root = $file.DirectoryName
            $blocker = $null
            if ($file.Name -eq 'java.exe' -and (Split-Path -Path $root -Leaf) -eq 'bin') {
                $kind = 'Java'
                $root = Split-Path -Path $root -Parent
            }
            elseif ($file.Name -eq 'hostfxr.dll') {
                $kind = 'DotNet'
                # host\fxr\<ver>\hostfxr.dll (a private .NET installation) or next to the app.
                if ($root -match '^(.+)\\host\\fxr\\[^\\]+$') { $root = $Matches[1] }
                else { $blocker = 'this is a self-contained .NET app: the app and the runtime share one folder.' }
            }
            elseif ($file.Name -match '^python3\d*\.dll$' -and (Test-Path -LiteralPath (Join-Path -Path $root -ChildPath 'python.exe'))) {
                $kind = 'Python'
            }
            if (-not $kind -or $seenRoots["$kind|$root"]) { continue }
            $seenRoots["$kind|$root"] = $true

            $isPackageRoot = $root.Length -le $workspace.Length
            $rootRel = if ($isPackageRoot) { '.' } else { $root.Substring($workspace.Length + 1) }
            $content = @($payload | Where-Object { $isPackageRoot -or $_.FullName.StartsWith("$root\", [StringComparison]::OrdinalIgnoreCase) })
            $other = @()
            if (-not $blocker) {
                $started = @($programs | Where-Object { $isPackageRoot -or $_.StartsWith("$rootRel\", [StringComparison]::OrdinalIgnoreCase) })
                $javaProduct = if ($kind -eq 'Java') { [string][Diagnostics.FileVersionInfo]::GetVersionInfo($file.FullName).ProductName }
                $other = @($content | Where-Object {
                    -not (_MsixTestRuntimeFile -Kind $kind -Path $_.FullName.Substring($root.Length + 1) -FullName $_.FullName -JavaProduct $javaProduct)
                } | ForEach-Object { $_.FullName.Substring($workspace.Length + 1) })
                if ($isPackageRoot) { $blocker = 'the runtime sits in the package root.' }
                elseif ($started)   { $blocker = "the app starts '$($started[0])', which is in the runtime folder." }
                elseif ($other)     { $blocker = "the folder also holds $($other.Count) file(s) that are not part of the runtime, such as '$($other[0])'." }
                elseif ($kind -eq 'Python') { $blocker = 'the app starts this Python by its path, and nothing can point it to the Python of a framework package.' }
            }
            [pscustomobject]@{
                Kind        = $kind
                RuntimeRoot = $rootRel
                Evidence    = $file.FullName.Substring($workspace.Length + 1)
                SizeMB      = [math]::Round(($content | Measure-Object -Property Length -Sum).Sum / 1MB, 1)
                CanAutoFix  = -not $blocker
                Blocker     = $blocker
                OtherFiles  = @($other | Select-Object -First 10)
            }
        }
        return @($results)
    } finally {
        if ($ws.Owned) { _MsixRemoveScratch -Path $workspace }
    }
}

#endregion
