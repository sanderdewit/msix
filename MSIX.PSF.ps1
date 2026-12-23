# Registry of known fixups: name -> { Dll (generic), HasBitSuffix }
# Bit-suffixed DLLs are stored as FileRedirectionFixup32.dll / 64.dll on disk
# but referenced as FileRedirectionFixup.dll inside the package/config.json.
$script:PsfFixupRegistry = [ordered]@{
    FileRedirectionFixup = @{ HasBitSuffix = $true  }
    MFRFixup             = @{ HasBitSuffix = $true  }   # TMurgent fork only
    RegLegacyFixups      = @{ HasBitSuffix = $true  }
    EnvVarFixup          = @{ HasBitSuffix = $true  }
    DynamicLibraryFixup  = @{ HasBitSuffix = $true  }
    TraceFixup           = @{ HasBitSuffix = $true  }
    WaitForDebuggerFixup = @{ HasBitSuffix = $true  }
    KernelTraceControl   = @{ HasBitSuffix = $false }
}

# PSF redirects a folder outside the package, such as C:\ProgramData\App, only
# when the package has a VFS folder. This file gives it one.
$script:PsfVfsFile = 'VFS\psf.txt'

#region --- Config builders -------------------------------------------------

function New-MsixPsfFileRedirectionConfig {
    <#
    .SYNOPSIS
        Builds a FileRedirectionFixup config hashtable for use with Add-MsixPsfV2.

    .DESCRIPTION
        Redirects file I/O matching one or more regex patterns under -Base
        into a writable, per-user location at runtime. Use this when an app
        writes log files, temp data, or settings to a folder that MSIX
        containerises as read-only.

    .PARAMETER Base
        Folder (relative to the chosen path type) whose contents are subject
        to redirection: 'VFS/ProgramFilesX64/<App>/logs', or '' for the whole
        package except its VFS folder.

    .PARAMETER Patterns
        One or more regex strings matched against filenames in -Base.

    .PARAMETER PathType
        What -Base starts from:
          packageRelative (default)  the package. A folder outside the package has
                                     a name under VFS: 'VFS/Common AppData/App' is
                                     C:\ProgramData\App.
          knownFolderRelative        a known folder: 'Documents/App', or Desktop,
                                     ProgramData, LocalAppData, RoamingAppData.
                                     config.json gets its name under VFS.
          packageDriveRelative       the drive of the package. PSF v2026.07.01 does
                                     nothing with such a rule. For C:\App use
                                     packageRelative and 'VFS/AppVPackageDrive/App'.

    .OUTPUTS
        [hashtable] suitable for Add-MsixPsfV2 -Fixups.

    .EXAMPLE
        # Chain into Add-MsixPsfV2
        $fixup = New-MsixPsfFileRedirectionConfig -Base 'VFS/ProgramFilesX64/App/logs' -Patterns '.*\.log','.*\.tmp'
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fixup) `
            -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # What the app saves in Documents\App goes to the private folder of the package
        New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative -Base 'Documents/App' -Patterns '.*'
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyString()]
        [string]$Base,
        [Parameter(Mandatory)]
        [string[]]$Patterns,
        [ValidateSet('packageRelative', 'packageDriveRelative', 'knownFolderRelative')]
        [string]$PathType = 'packageRelative'
    )
    if ($PathType -eq 'packageRelative' -and -not $Base.Trim('/', '\')) {
        # To PSF, every path on the PC is a path under VFS in the package:
        # C:\Data is VFS\AppVPackageDrive\Data. Without this, whatever the app saves
        # anywhere, also in Documents, lands in the private folder of the package.
        $Base     = ''
        $Patterns = @($Patterns | ForEach-Object { "(?!VFS\\)(?:$_)" })
    }
    if ($PathType -eq 'knownFolderRelative' -and -not (_MsixConvertToPsfKnownFolder -Base $Base)) {
        throw "-Base '$Base' does not start with a known folder. Use Documents, Desktop, ProgramData, LocalAppData, RoamingAppData, or another name that PSF has for a folder under VFS, such as 'Common Desktop'. An example: 'ProgramData/Contoso'."
    }
    return @{
        dll    = 'FileRedirectionFixup.dll'
        config = @{
            redirectedPaths = @{
                $PathType = @(@{ base = $Base; patterns = [array]$Patterns })
            }
        }
    }
}

function New-MsixPsfRegLegacyConfig {
    <#
    .SYNOPSIS
        Builds a RegLegacyFixups config hashtable. Supports all four types
        documented by the TMurgent PSF fork:

          - ModifyKeyAccess   downgrade FULL/RW masks (default)
          - FakeDelete        report success when the app may not delete a key
          - DeletionMarker    let the app see a key as deleted
          - Hklm2Hkcu         send keys that the app creates under HKLM to HKCU (per-user)

    .PARAMETER Hive
        Registry hive the rule applies to: HKCU or HKLM.

    .PARAMETER Patterns
        The keys the rule is for, without the hive. A path such as
        'SOFTWARE\App\*', where * stands for anything; '\*' at the end is the
        key itself and everything under it. Or a regular expression for the
        whole path, with double backslashes: 'SOFTWARE\\(App|Tool).*'.

        PSF has no patterns for Hklm2Hkcu: it is for every key that the app
        creates under HKLM. Such a key starts empty. A key that the app only
        opens for writing stays denied.

    .PARAMETER Type
        Behaviour: ModifyKeyAccess (default), FakeDelete, DeletionMarker,
        or Hklm2Hkcu.

    .PARAMETER Access
        Required when -Type is ModifyKeyAccess. Downgrade mapping like
        Full2MaxAllowed, Full2RW, Full2R, RW2R or RW2MaxAllowed. (PSF does
        not know NotAllowed; a rule with it does nothing.)

    .OUTPUTS
        [hashtable] suitable for Add-MsixPsfV2 -Fixups.

    .EXAMPLE
        # Modify access mask
        New-MsixPsfRegLegacyConfig -Type ModifyKeyAccess -Hive HKCU `
            -Access Full2MaxAllowed -Patterns 'SOFTWARE\App\*'

    .EXAMPLE
        # Let the app think it deleted the key
        New-MsixPsfRegLegacyConfig -Type FakeDelete -Hive HKLM `
            -Patterns 'SOFTWARE\App\Uninstall'

    .EXAMPLE
        # Send the keys that the app creates to HKCU, then chain into Add-MsixPsfV2
        $fixup = New-MsixPsfRegLegacyConfig -Type Hklm2Hkcu -Hive HKLM `
            -Patterns 'SOFTWARE\App\*'
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fixup) `
            -Pfx cert.pfx -PfxPassword $pw
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [ValidateSet('HKCU', 'HKLM')]
        [string]$Hive,
        [Parameter(Mandatory)]
        [string[]]$Patterns,
        [ValidateSet('ModifyKeyAccess', 'FakeDelete', 'DeletionMarker', 'Hklm2Hkcu')]
        [string]$Type = 'ModifyKeyAccess',
        # Required only for ModifyKeyAccess
        [ValidateSet('Full2RW','Full2R','Full2MaxAllowed','RW2R','RW2MaxAllowed','NotAllowed')]
        [string]$Access
    )

    if ($Type -eq 'ModifyKeyAccess' -and -not $Access) {
        throw '-Access is required when -Type ModifyKeyAccess. Try Full2MaxAllowed.'
    }

    $remediation = [ordered]@{
        hive     = $Hive
        patterns = [array]$Patterns
    }
    if ($Type -eq 'ModifyKeyAccess') {
        $remediation['access'] = $Access
    }

    return @{
        dll    = 'RegLegacyFixups.dll'
        config = @{
            type        = $Type
            remediation = @($remediation)
        }
    }
}

function New-MsixPsfEnvVarConfig {
    <#
    .SYNOPSIS
        Builds an EnvVarFixup config hashtable for use with Add-MsixPsfV2.

    .DESCRIPTION
        Injects environment variables into the target process at startup
        without modifying the user or machine environment. Use for apps that
        need a configuration var set inside the package container only.

    .PARAMETER Variables
        Hashtable of name/value pairs to set for the target process.

    .OUTPUTS
        [hashtable] suitable for Add-MsixPsfV2 -Fixups.

    .EXAMPLE
        $env = New-MsixPsfEnvVarConfig -Variables @{ MY_VAR = 'value'; ANOTHER = 'val2' }
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($env) `
            -Pfx cert.pfx -PfxPassword $pw
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Variables
    )
    return @{
        dll    = 'EnvVarFixup.dll'
        config = @{ envVars = $Variables }
    }
}

function New-MsixPsfDynamicLibraryConfig {
    <#
    .SYNOPSIS
        Builds a DynamicLibraryFixup config hashtable. Maps DLL imports to
        package-relative replacement DLLs at runtime.

    .DESCRIPTION
        Use when an app imports a DLL by name and the OS loader can't find it
        (because it's vendored at a non-standard relative path). Each entry
        names a DLL and where the runtime should redirect to.

        For the "just add a search path" case, prefer the manifest-only fix:
        Add-MsixLoaderSearchPathOverride.

    .PARAMETER Mappings
        Array of hashtables: @{ name='foo.dll'; filepath='VFS/ProgramFilesX64/App/lib/foo.dll' }

    .EXAMPLE
        $dyn = New-MsixPsfDynamicLibraryConfig -Mappings @(
            @{ name='liba.dll'; filepath='VFS/ProgramFilesX64/App/lib/liba.dll' }
            @{ name='libb.dll'; filepath='VFS/ProgramFilesX64/App/lib/libb.dll' }
        )
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($dyn) -Pfx cert.pfx -PfxPassword 'P@ss'
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [hashtable[]]$Mappings
    )
    foreach ($m in $Mappings) {
        if (-not $m.name)     { throw "Each mapping needs 'name'." }
        if (-not $m.filepath) { throw "Each mapping needs 'filepath'." }
    }
    return @{
        dll    = 'DynamicLibraryFixup.dll'
        config = @{
            relativePaths = @($Mappings | ForEach-Object {
                [ordered]@{ name = $_.name; filepath = $_.filepath }
            })
        }
    }
}


function New-MsixPsfWaitForDebuggerConfig {
    <#
    .SYNOPSIS
        Builds a WaitForDebuggerFixup config hashtable.

    .DESCRIPTION
        At process startup the fixup blocks until a debugger attaches —
        invaluable when investigating apps that crash before you can attach.

        Strip this fixup before shipping a production package; it's a
        diagnostic helper only.

    .PARAMETER Processes
        Optional array of process names (without .exe) the fixup should block
        on. If omitted, the fixup applies to whatever process loads it.

    .EXAMPLE
        $wait = New-MsixPsfWaitForDebuggerConfig
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($wait) -Pfx cert.pfx -PfxPassword 'P@ss'
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [string[]]$Processes
    )
    $cfg = @{}
    if ($Processes) {
        $cfg['processes'] = @($Processes | ForEach-Object { @{ executable = $_ } })
    }
    return @{
        dll    = 'WaitForDebuggerFixup.dll'
        config = $cfg
    }
}


function New-MsixPsfArgument {
    <#
    .SYNOPSIS
        Returns a hashtable describing per-application command-line arguments
        and (optionally) a working directory. Pass to Add-MsixPsfV2 -AppOptions.

        Maps to the top-level `applications[].arguments` field documented at
        https://learn.microsoft.com/en-us/windows/msix/psf/psf-launch-apps-with-parameters

    .PARAMETER AppId
        Application Id (as in AppxManifest.xml) the arguments apply to.

    .PARAMETER Arguments
        Command-line argument string passed to the application.

    .PARAMETER WorkingDirectory
        Optional package-relative working directory.

    .OUTPUTS
        [hashtable] suitable for Add-MsixPsfV2 -AppOptions.

    .EXAMPLE
        # Pass through to Add-MsixPsfV2 via -AppOptions
        $opt   = New-MsixPsfArgument -AppId 'App' -Arguments '/bootfromsettingshortcut'
        $fixup = New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log'
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fixup) `
            -AppOptions @($opt) -Pfx cert.pfx -PfxPassword $pw
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [string]$AppId,
        [string]$Arguments,
        [string]$WorkingDirectory
    )
    $h = @{ id = $AppId }
    if ($Arguments)        { $h['arguments']        = $Arguments }
    if ($WorkingDirectory) { $h['workingDirectory'] = $WorkingDirectory }
    return $h
}

function New-MsixPsfStartScriptConfig {
    <#
    .SYNOPSIS
        Builds a PSF startScript / endScript block (per-application).

    .DESCRIPTION
        Used by PSFLauncher to run a PowerShell script before (startScript) or
        after (endScript) the target application. Requires StartingScriptWrapper.ps1
        from PSFBinaries.zip alongside the script in the package.

        The script runs under the execution policy of the PC. Windows clients
        allow no scripts by default: the app then starts without it, and nobody
        gets a message. -ExecutionPolicy gives the app a policy of its own. A
        policy that an administrator set with Group Policy comes first.

        See https://learn.microsoft.com/en-us/windows/msix/psf/create-shortcut-with-script-package-support-framework

    .PARAMETER AppId
        Application Id this script attaches to.

    .PARAMETER ScriptPath
        Package-relative path to the .ps1 script (e.g. "ContosoExpenses\createshortcut.ps1").

    .PARAMETER ScriptArguments
        Optional argument string passed to the script.

    .PARAMETER RunInVirtualEnvironment
        If true, the script runs inside the package container; otherwise on the host.

    .PARAMETER RunOnce
        If true, the script runs only the first time the application is launched.

    .PARAMETER ShowWindow
        If true, the PowerShell host window is visible.

    .PARAMETER WaitForScriptToFinish
        If true, the application start blocks until the script exits.

    .PARAMETER StopOnScriptError
        If true, the app does not start when the script returns another exit
        code than 0, and the user gets a message. Turns -WaitForScriptToFinish
        on. For a start script only.

        A script that the execution policy does not allow never runs, so it
        cannot stop the app: use -ExecutionPolicy as well. With -RunOnce, PSF
        counts a failed script as run: the next start skips it, and the app
        starts.

    .PARAMETER Timeout
        Seconds to wait for the script before giving up. 0 = no timeout.

    .PARAMETER ExecutionPolicy
        The PowerShell execution policy for the scripts of this Application.
        RemoteSigned is enough for a script in the package. Without this
        parameter the policy of the PC applies.

        There is no AllSigned: PSF starts every script through a script of its
        own, and that one is not signed.

    .PARAMETER EndScript
        If specified, returned as endScript instead of startScript.

    .OUTPUTS
        [hashtable] suitable for Add-MsixPsfV2 -AppOptions.

    .EXAMPLE
        # Pre-launch shortcut creation, blocking until finished
        $opt = New-MsixPsfStartScriptConfig -AppId 'App' `
            -ScriptPath 'createshortcut.ps1' -RunOnce -WaitForScriptToFinish `
            -ExecutionPolicy RemoteSigned
        Add-MsixPsfV2 -PackagePath app.msix `
            -Fixups @( New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log' ) `
            -AppOptions @($opt) `
            -AdditionalFiles @('C:\src\createshortcut.ps1') `
            -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # Post-exit cleanup
        New-MsixPsfStartScriptConfig -AppId 'App' -ScriptPath 'cleanup.ps1' -EndScript `
            -ExecutionPolicy RemoteSigned

    .EXAMPLE
        # A script that also runs where the PC allows no scripts, and without
        # which the app must not start
        $opt = New-MsixPsfStartScriptConfig -AppId 'App' -ScriptPath 'setup.ps1' `
            -ExecutionPolicy RemoteSigned -StopOnScriptError
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @() -AppOptions $opt `
            -AdditionalFiles 'C:\src\setup.ps1' -Pfx cert.pfx -PfxPassword $pw
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [string]$AppId,
        [Parameter(Mandatory)]
        [string]$ScriptPath,
        [string]$ScriptArguments,
        [switch]$RunInVirtualEnvironment,
        [switch]$RunOnce,
        [switch]$ShowWindow,
        [switch]$WaitForScriptToFinish,
        [switch]$StopOnScriptError,
        [int]$Timeout = 0,
        [ValidateSet('RemoteSigned', 'Unrestricted', 'Bypass')]
        [string]$ExecutionPolicy,
        [switch]$EndScript
    )
    if ($StopOnScriptError -and $EndScript) {
        Write-MsixLog -Level Warning -Message "StopOnScriptError does nothing for the end script '$ScriptPath': it runs after the app."
    } elseif ($StopOnScriptError -and $RunOnce) {
        Write-MsixLog -Level Warning -Message "PSF counts the start script '$ScriptPath' as run when it fails too. With RunOnce and StopOnScriptError the app therefore stops once, and starts without the script the next time."
    }
    $script = [ordered]@{
        scriptPath              = $ScriptPath
        runInVirtualEnvironment = [bool]$RunInVirtualEnvironment
        runOnce                 = [bool]$RunOnce
        showWindow              = [bool]$ShowWindow
        waitForScriptToFinish   = [bool]($WaitForScriptToFinish -or $StopOnScriptError)
        stopOnScriptError       = [bool]$StopOnScriptError
    }
    if ($ScriptArguments) { $script['scriptArguments']     = $ScriptArguments }
    if ($Timeout -gt 0)   { $script['timeout']             = $Timeout }
    if ($ExecutionPolicy) { $script['scriptExecutionMode'] = "-ExecutionPolicy $ExecutionPolicy" }

    return @{
        appId  = $AppId
        kind   = if ($EndScript) { 'endScript' } else { 'startScript' }
        block  = $script
    }
}

function New-MsixPsfTraceConfig {
    <#
    .SYNOPSIS
        Builds a TraceFixup config hashtable for use with Add-MsixPsfV2.

    .DESCRIPTION
        TraceFixup logs filesystem and registry calls made by the target
        process, classified by failure mode. Pair with DebugView (or
        equivalent) to capture the trace stream while reproducing an issue.

    .PARAMETER FilesystemLevel
        Which failed filesystem calls to log: allFailures, unexpectedFailures
        (default), or ignore. unexpectedFailures leaves out files and folders that
        are not there. Get-MsixCompatibilityReport needs those too.

    .PARAMETER RegistryLevel
        Which failed registry calls to log: allFailures, unexpectedFailures (not
        for keys and values that are not there), or ignore (default).

    .OUTPUTS
        [hashtable] suitable for Add-MsixPsfV2 -Fixups.

    .EXAMPLE
        $trace = New-MsixPsfTraceConfig -FilesystemLevel allFailures
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($trace) `
            -Pfx cert.pfx -PfxPassword $pw
    #>
    [OutputType([hashtable])]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [ValidateSet('allFailures', 'unexpectedFailures', 'ignore')]
        [string]$FilesystemLevel = 'unexpectedFailures',
        [ValidateSet('allFailures', 'unexpectedFailures', 'ignore')]
        [string]$RegistryLevel   = 'ignore'
    )
    return @{
        dll    = 'TraceFixup.dll'
        config = @{
            traceLevels = @{
                filesystem = $FilesystemLevel
                registry   = $RegistryLevel
            }
        }
    }
}

#endregion

#region --- Config.json generation -----------------------------------------

# Rules PSF applies to config.json that this region depends on (PsfRuntime
# Config.cpp / main.cpp, the same in every release from v2022.07.10 on):
#   - processes[].executable is a regular expression matched, case-sensitive,
#     against the whole exe name without extension; the FIRST match is used.
#   - Of the fixups in that entry only the FIRST one per DLL gets its settings.

function _MsixEscapePsfProcessName {
    # A name as an expression for PSF: an exe name in processes[].executable, or
    # an environment variable. 'notepad++' is not a valid regular expression,
    # and PSF stops at one. A dot matches itself.
    [OutputType([string])]
    param([string]$Name)
    return $Name -replace '([+()\[\]{}^$])', '\$1'
}

function _MsixTestPsfProcessPattern {
    # Whether PSF applies a processes[] entry to an exe name (no extension).
    # A literal name counts too, also one that is not a valid pattern.
    [OutputType([bool])]
    param([string]$Pattern, [string]$Name)
    if ($Pattern -ceq $Name) { return $true }
    try { return [regex]::IsMatch($Name, "^(?:$Pattern)$") } catch { return $false }
}

function _MsixMergePsfNode {
    <#
    The settings of one fixup, given twice, as one: objects are merged key by
    key; a list gets the items it does not have yet, and an item with the same
    'name' (an environment variable, a DLL mapping) replaces the old one; for
    anything else the new value wins, with a log line.
    #>
    param([AllowNull()] $Old, [AllowNull()] $New, [string]$Where)
    if ($Old -is [System.Collections.IDictionary] -and $New -is [System.Collections.IDictionary]) {
        $node = [ordered]@{}
        foreach ($key in @($Old.Keys)) { $node[$key] = $Old[$key] }
        foreach ($key in @($New.Keys)) {
            if ($node.Contains($key)) { $node[$key] = _MsixMergePsfNode -Old $node[$key] -New $New[$key] -Where "$Where $key" }
            else { $node[$key] = $New[$key] }
        }
        return $node
    }
    if ($Old -is [array] -and $New -is [array]) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($item in $Old) { $list.Add($item) }
        foreach ($item in $New) {
            $text = _MsixGetNodeText -Value $item
            $at = -1
            $same = $false
            for ($i = 0; $i -lt $list.Count; $i++) {
                if ((_MsixGetNodeText -Value $list[$i]) -ceq $text) { $same = $true; break }
                if ($item -is [System.Collections.IDictionary] -and $list[$i] -is [System.Collections.IDictionary] -and
                    $item['name'] -and $item['name'] -eq $list[$i]['name'] -and $item['architecture'] -eq $list[$i]['architecture']) { $at = $i }
            }
            if ($same) { continue }
            if ($at -ge 0) {
                Write-MsixLog -Level Info -Message "$Where '$($item['name'])' was already set; the new value replaces it."
                $list[$at] = $item
            } else { $list.Add($item) }
        }
        return , $list.ToArray()
    }
    if ((_MsixGetNodeText -Value $Old) -cne (_MsixGetNodeText -Value $New)) {
        Write-MsixLog -Level Info -Message "$Where was already set; the new value replaces it."
    }
    return $New
}

function _MsixGetPsfFixupBaseName {
    # 'EnvVarFixup' for EnvVarFixup.dll, EnvVarFixup64.dll or a path to either:
    # what PSF compares when it looks up a fixup's settings.
    [OutputType([string])]
    param([string]$Dll)
    return ($Dll -split '[\\/]')[-1] -replace '\.dll$', '' -replace '(?:32|64)$', ''
}

function _MsixConvertToPsfKeyPattern {
    # PSF compares a registry key, without its hive, with a regular expression
    # for the whole path. The path 'SOFTWARE\App\*' is not a valid one ('\A'),
    # so PSF skips the rule. In an expression a separator is a double backslash.
    [OutputType([string])]
    param([string]$Pattern)
    $isPath = $Pattern -notmatch '\\\\|^\^|^\.\*' -and $Pattern -match '\\|(?<![.\])])\*'
    if ($isPath) { $Pattern = $Pattern.Replace('.*', '*') -replace '([\\.+?()\[\]{}^$|])', '\$1' }
    # 'App\*' is meant as App and everything under it.
    $Pattern = $Pattern -replace '\\\\\*$', '(\\.*)?'
    if ($isPath) { $Pattern = $Pattern -replace '(?<!\.)\*', '.*' }
    return $Pattern
}

function _MsixConvertToPsfMarkerKey {
    # The expression for the key of a DeletionMarker. PSF compares it with the
    # path of the open key, two backslashes and the rest of the path, so every
    # separator has to match two of them, also the one after the hive.
    [OutputType([string])]
    param([string]$Pattern)
    $key = [regex]::Replace(($Pattern -replace '^\^', ''), '(\\\\)(?![+*?{])|\\.', {
        param($match)
        if ($match.Groups[1].Success) { '\\+' } else { $match.Value }
    })
    if ($key.Contains('|')) { $key = "(?:$key)" }
    return "\\*$key"
}

function _MsixConvertToPsfKnownFolder {
    # 'Documents/App' as PSF names it, 'VFS/Personal/App', or nothing for a folder
    # that PSF does not know.
    [OutputType([string])]
    param([AllowNull()] [string]$Base)
    $name, $rest = $Base.Replace('\', '/').Trim('/') -split '/', 2
    $folder = switch ($name) {
        'Documents'                                 { 'Personal' }
        { $_ -in 'Desktop', 'ThisPCDesktopFolder' } { 'ThisPCDesktopFolder' }
        'AppVPackageDrive'                          { 'AppVPackageDrive' }
        'UserProgramFiles'                          { }     # a folder in packages, but PSF has no such name
        default                                     { _MsixResolveVfsFolderToken -Token $name }
    }
    if ($folder) { return (@('VFS', $folder, $rest) | Where-Object { $_ }) -join '/' }
}

function _MsixAddPsf32BitRule {
    # In a 64-bit program, PSF calls C:\Program Files\App 'VFS\ProgramFilesX64\App'.
    # In a 32-bit one it takes it for a folder on the drive, so there a rule for
    # that folder needs a second one with the other name.
    param([Parameter(Mandatory)] [System.Collections.IDictionary]$Config)
    foreach ($fixup in @($Config['processes'] | ForEach-Object { $_['fixups'] } | Where-Object { $_ })) {
        if ((_MsixGetPsfFixupBaseName -Dll $fixup['dll']) -ne 'FileRedirectionFixup' -or -not $fixup['config']) { continue }
        $paths = $fixup['config']['redirectedPaths']
        if (-not $paths -or -not $paths['packageRelative']) { continue }
        $extra = @(foreach ($rule in $paths['packageRelative']) {
            if ($rule['base'] -notmatch '^/?VFS[/\\]ProgramFiles(Common)?X64(?=[/\\]|$)') { continue }
            $copy = [ordered]@{}
            foreach ($key in $rule.Keys) { $copy[$key] = $rule[$key] }
            $folder = if ($matches[1]) { 'Program Files/Common Files' } else { 'Program Files' }
            $copy['base'] = "VFS/AppVPackageDrive/$folder$($rule['base'].Substring($matches[0].Length))"
            $copy
        })
        $paths['packageRelative'] = _MsixMergePsfNode -Old @($paths['packageRelative']) -New $extra -Where 'FileRedirectionFixup'
    }
}

function _MsixConvertToPsfFixup {
    <#
    A fixup (from _MsixConvertToNode) with its settings in the form PSF reads.

    The New-MsixPsf*Config helpers have a simpler form for some of them. Versions
    before 0.75.7 (FileRedirectionFixup: 0.75.9) wrote that form to config.json,
    where PSF ignores it or does not load the fixup:
      FileRedirectionFixup knownFolderRelative; PSF wants the name of the folder
                           under VFS. It also has a form knownFolders, but no path
                           matches such a rule in v2026.07.01 (measured): PSF
                           compares every path as one under VFS
      EnvVarFixup          a table of variables; PSF wants a list
      RegLegacyFixups      one type for all rules, and key paths; PSF wants a
                           list with the type in each rule, and expressions
      DynamicLibraryFixup  relativePaths; PSF wants relativeDllPaths, and a
                           switch that turns them on
    Settings that are in PSF's form already are returned as they are.
    #>
    [OutputType([System.Collections.IDictionary])]
    param([Parameter(Mandatory)] [System.Collections.IDictionary]$Fixup)
    $config = $Fixup['config']
    if ($config -isnot [System.Collections.IDictionary]) { return $Fixup }
    $base = _MsixGetPsfFixupBaseName -Dll $Fixup['dll']

    $paths = if ($base -eq 'FileRedirectionFixup') { $config['redirectedPaths'] }
    if ($paths -is [System.Collections.IDictionary] -and $paths['knownFolderRelative']) {
        $rules = @($paths['knownFolderRelative'])
        foreach ($rule in $rules) {
            $folder = _MsixConvertToPsfKnownFolder -Base $rule['base']
            if ($folder) { $rule['base'] = $folder }
            else { Write-MsixLog -Level Warning -Message "PSF does not know the folder '$($rule['base'])'; the rule does nothing." }
        }
        $paths['packageRelative'] = @(@($paths['packageRelative']) + $rules | Where-Object { $_ })
        $paths.Remove('knownFolderRelative')
    }

    if ($base -eq 'EnvVarFixup' -and $config['envVars'] -is [System.Collections.IDictionary]) {
        # The name is an expression too. PSF skips a variable without useregistry.
        $table = $config['envVars']
        $config['envVars'] = @(foreach ($name in @($table.PSBase.Keys)) {
            [ordered]@{ name = _MsixEscapePsfProcessName -Name $name; value = [string]$table[$name]; useregistry = 'false' }
        })
    }

    if ($base -eq 'DynamicLibraryFixup' -and $config['relativePaths']) {
        $config['forcePackageDllUse'] = $true
        $config['relativeDllPaths'] = @(foreach ($path in @($config['relativePaths'])) {
            $path['filepath'] = ([string]$path['filepath']).Replace('/', '\').TrimStart('\')
            $path
        })
        $config.Remove('relativePaths')
    }

    if ($base -eq 'RegLegacyFixups' -and $config['remediation']) {
        # PSF compares these names case-sensitively.
        $names = @{}
        foreach ($name in 'ModifyKeyAccess', 'FakeDelete', 'DeletionMarker', 'HKLM2HKCU',
                          'Full2RW', 'Full2R', 'Full2MaxAllowed', 'RW2R', 'RW2MaxAllowed') { $names[$name] = $name }
        $rules = foreach ($rule in @($config['remediation'])) {
            if ($rule['type']) { $rule; continue }
            $type = [string]$config['type']
            if ($names[$type]) { $type = $names[$type] }
            $patterns = @(foreach ($pattern in @($rule['patterns'])) { _MsixConvertToPsfKeyPattern -Pattern $pattern })
            switch ($type) {
                'HKLM2HKCU' {
                    if (@($patterns | Where-Object { $_ -ne '.*' })) {
                        Write-MsixLog -Level Warning -Message "PSF applies Hklm2Hkcu to every key under HKLM, not only: $(@($rule['patterns']) -join ', ')"
                    }
                    [ordered]@{ type = $type; hive = $rule['hive'] }
                }
                'DeletionMarker' {
                    # The key is an expression; the patterns are for the names of values.
                    foreach ($pattern in $patterns) {
                        [ordered]@{ type = $type; hive = $rule['hive']; key = _MsixConvertToPsfMarkerKey -Pattern $pattern; patterns = @() }
                    }
                }
                default {
                    $new = [ordered]@{ type = $type; hive = $rule['hive']; patterns = $patterns }
                    if ($rule['access']) {
                        $new['access'] = $names[[string]$rule['access']]
                        if (-not $new['access']) {
                            $new['access'] = $rule['access']
                            Write-MsixLog -Level Warning -Message "PSF does not know the RegLegacyFixups access '$($rule['access'])'; the rule does nothing."
                        }
                    }
                    $new
                }
            }
        }
        $Fixup['config'] = @([ordered]@{ remediation = @($rules) })
    }
    return $Fixup
}

function _MsixMovePsfScriptSetting {
    <#
    Moves two settings of a script to where PSF reads them: the Application.
    New-MsixPsfStartScriptConfig gives them with the script. Versions before
    0.75.10 left stopOnScriptError there in config.json, where PSF ignores it.

    -Existing: the entry comes from the package, so a setting that starts to
    work now gets a warning, and one the Application already has stays.
    #>
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary]$Entry,
        [switch]$Existing
    )
    foreach ($kind in 'startScript', 'endScript') {
        $block = $Entry[$kind]
        if ($block -isnot [System.Collections.IDictionary]) { continue }
        foreach ($key in 'scriptExecutionMode', 'stopOnScriptError') {
            $value = $block[$key]
            if ($null -eq $value) { continue }
            $block.Remove($key)
            # PSF has no stopOnScriptError for an end script.
            if ($key -eq 'stopOnScriptError' -and $kind -eq 'endScript') { continue }
            if ($Existing) {
                if (-not $value -or $null -ne $Entry[$key]) { continue }
                Write-MsixLog -Level Warning -Message "Application '$($Entry['id'])' had $key in its $kind, where PSF does not read it. It is moved to the right place, so it starts to work now: test the app again."
            }
            $Entry[$key] = $value
        }
    }
    $start = $Entry['startScript']
    if ($Entry['stopOnScriptError'] -and $start -is [System.Collections.IDictionary] -and $start['waitForScriptToFinish'] -eq $false) {
        Write-MsixLog -Level Warning -Message "Application '$($Entry['id'])': PSF does not start an app with stopOnScriptError and without waitForScriptToFinish. Waiting for the start script is turned on."
        $start['waitForScriptToFinish'] = $true
    }
}

function _MsixMergePsfFixup {
    # The fixups of one process, with one entry per DLL.
    param([AllowNull()] [object[]]$Old, [AllowNull()] [object[]]$New)
    $list = [System.Collections.Generic.List[object]]::new()
    foreach ($fixup in @($Old) + @($New)) {
        if ($null -eq $fixup) { continue }
        $base = _MsixGetPsfFixupBaseName -Dll $fixup['dll']
        $known = $list | Where-Object { (_MsixGetPsfFixupBaseName -Dll $_['dll']) -eq $base } | Select-Object -First 1
        if (-not $known) { $list.Add((_MsixConvertToNode -Value $fixup)); continue }
        if ($null -eq $fixup['config']) { continue }
        if ($null -eq $known['config']) { $known['config'] = $fixup['config'] }
        else { $known['config'] = _MsixMergePsfNode -Old $known['config'] -New $fixup['config'] -Where $base }
    }
    return , $list.ToArray()
}

function _MsixBuildPsfConfig {
    <#
    The contents of a PSF config.json as an ordered dictionary, for a package
    without PSF (-Config $null) and for one that has it. Everything already in
    -Config stays, including settings this module does not know.

    -App holds one object per Application PSF starts: Id, and Executable, the
    program's package-relative path. Their programs get every fixup without a
    'process'. One with a 'process' is for the programs that this expression
    matches; as in PSF, the first expression that matches a program counts.
    #>
    [OutputType([System.Collections.Specialized.OrderedDictionary])]
    param(
        [AllowNull()] $Config,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [object[]]$App,
        [AllowNull()] [AllowEmptyCollection()] [hashtable[]]$Fixups,
        [string]$WorkingDirectory,
        [hashtable[]]$AppOptions
    )

    $result = [ordered]@{ applications = @(); processes = @() }
    $existing = _MsixConvertToNode -Value $Config
    if ($existing) { foreach ($key in @($existing.Keys)) { $result[$key] = $existing[$key] } }

    $entries = [System.Collections.Generic.List[object]]::new()
    foreach ($entry in @($result['applications'])) {
        if ($null -eq $entry) { continue }
        _MsixMovePsfScriptSetting -Entry $entry -Existing
        $entries.Add($entry)
    }
    $processes = [System.Collections.Generic.List[object]]::new()
    foreach ($process in @($result['processes'])) {
        if ($null -eq $process) { continue }
        if ($process['fixups']) {
            $process['fixups'] = @(foreach ($fixup in @($process['fixups'])) {
                if ($null -eq $fixup) { continue }
                $before = _MsixGetNodeText -Value $fixup
                $fixup = _MsixConvertToPsfFixup -Fixup $fixup
                if ((_MsixGetNodeText -Value $fixup) -cne $before) {
                    Write-MsixLog -Level Warning -Message "The settings of $($fixup['dll']) for '$($process['executable'])' were in a form that PSF does not read. They are corrected, so this fixup starts to work now: test the app again."
                }
                $fixup
            })
        }
        $processes.Add($process)
    }
    $forAll = [System.Collections.Generic.List[object]]::new()
    $named  = [System.Collections.Generic.List[object]]::new()     # one per 'process': Pattern and Fixups
    foreach ($fixup in @($Fixups)) {
        if ($null -eq $fixup) { continue }
        $fixup = _MsixConvertToNode -Value $fixup
        $pattern = [string]$fixup['process']
        if (-not $pattern) { $forAll.Add((_MsixConvertToPsfFixup -Fixup $fixup)); continue }
        $group = $named | Where-Object { $_.Pattern -ceq $pattern } | Select-Object -First 1
        if (-not $group) {
            $group = [pscustomobject]@{ Pattern = $pattern; Fixups = [System.Collections.Generic.List[object]]::new() }
            $named.Add($group)
        }
        $fixup.Remove('process')
        # Without a DLL it says that these programs get no fixups.
        if ($fixup['dll']) { $group.Fixups.Add((_MsixConvertToPsfFixup -Fixup $fixup)) }
    }

    # ── applications[]: what the launcher starts, and how ─────────────────
    foreach ($item in $App) {
        $entry = $entries | Where-Object { $_['id'] -eq $item.Id } | Select-Object -First 1
        if (-not $entry) {
            $entry = [ordered]@{ id = $item.Id; executable = ([string]$item.Executable).Replace('\', '/') }
            $entries.Add($entry)
        }
        if ($WorkingDirectory) { $entry['workingDirectory'] = $WorkingDirectory }
    }
    foreach ($option in @($AppOptions)) {
        if (-not $option) { continue }
        $isScript = $option['kind'] -in 'startScript', 'endScript'
        $id = if ($isScript) { $option['appId'] } else { $option['id'] }
        if (-not $id) { continue }
        $entry = $entries | Where-Object { $_['id'] -eq $id } | Select-Object -First 1
        if (-not $entry) {
            Write-MsixLog -Level Warning -Message "PSF options for Application '$id' are not used: PSF starts no Application with that Id in this package ($(@($entries | ForEach-Object { $_['id'] }) -join ', '))."
            continue
        }
        if ($isScript) {
            $kind = if ($option['kind'] -eq 'endScript') { 'endScript' } else { 'startScript' }
            $entry[$kind] = _MsixConvertToNode -Value $option['block']
            continue
        }
        if ($option['arguments'])        { $entry['arguments']        = $option['arguments'] }
        if ($option['workingDirectory']) { $entry['workingDirectory'] = $option['workingDirectory'] }
        # A launcher setting this module has no parameter for. Never an empty
        # one: with "startScript": null in config.json PSF does not start the app.
        foreach ($key in @($option.PSBase.Keys)) {
            if ($key -in 'id', 'executable', 'arguments', 'workingDirectory' -or $null -eq $option[$key]) { continue }
            $entry[$key] = _MsixConvertToNode -Value $option[$key]
        }
    }
    foreach ($entry in $entries) { _MsixMovePsfScriptSetting -Entry $entry }

    # ── processes[]: which fixups load in which program ───────────────────
    # First the Applications' programs, by name; then each 'process', for the
    # other programs of the app.
    $targets = @(foreach ($item in $App) {
        $name = ((([string]$item.Executable) -split '[\\/]')[-1]) -replace '\.[^.]*$', ''
        @{ Name = $name; Own = _MsixEscapePsfProcessName -Name $name; Fixups = $forAll }
    }) + @(foreach ($group in $named) { @{ Name = $group.Pattern; Own = $group.Pattern; Fixups = @() } })
    foreach ($target in $targets) {
        $name  = $target.Name
        $own   = $target.Own
        $group = $named | Where-Object { _MsixTestPsfProcessPattern -Pattern $_.Pattern -Name $name } | Select-Object -First 1
        $newFixups = @($target.Fixups) + @(if ($group) { $group.Fixups })
        $match = -1
        for ($i = 0; $i -lt $processes.Count; $i++) {
            if (_MsixTestPsfProcessPattern -Pattern $processes[$i]['executable'] -Name $name) { $match = $i; break }
        }
        if ($match -lt 0) {
            $processes.Add([ordered]@{ executable = $own; fixups = _MsixMergePsfFixup -Old @() -New $newFixups })
            continue
        }
        $process = $processes[$match]
        $merged = _MsixMergePsfFixup -Old $process['fixups'] -New $newFixups
        if ($process['executable'] -cin $name, $own) {
            $process['executable'] = $own
            $process['fixups'] = $merged
        } elseif ($newFixups.Count -gt 0) {
            # A pattern that covers more programs, such as '.*'. An entry after
            # it would never be used, so this program gets its own before it.
            $processes.Insert($match, [ordered]@{ executable = $own; fixups = $merged })
        }
    }

    $result['applications'] = $entries.ToArray()
    $result['processes']    = $processes.ToArray()
    return $result
}

function New-MsixPsfConfig {
    <#
    .SYNOPSIS
        Generates a complete PSF config.json string from a manifest, fixups, and
        optional per-application options (arguments, workingDirectory, startScript,
        endScript).
    .DESCRIPTION
        Every Application with an Executable gets an applications[] entry and a
        processes[] entry with all -Fixups. PSF uses one fixups[] entry per DLL,
        so several fixups for the same DLL are merged into one.

        A fixup with a 'process' is for other programs: see Add-MsixPsfV2.
    .PARAMETER AppOptions
        Hashtables produced by New-MsixPsfArgument and New-MsixPsfStartScriptConfig.
        Each is merged into the matching application entry by AppId.
    .OUTPUTS
        [string] JSON
        .EXAMPLE
        # Build a PSF config.json for a manifest + fixups
        [xml]$m = Get-MsixManifest -Path app.msix
        $json = New-MsixPsfConfig -Manifest $m -Fixups @($frf)

    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [xml]$Manifest,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [hashtable[]]$Fixups,
        [string]$WorkingDirectory,
        [hashtable[]]$AppOptions
    )

    $apps = @(foreach ($node in @($Manifest.Package.Applications.Application | Where-Object { $null -ne $_ })) {
        if (-not $node.GetAttribute('Executable')) { continue }
        [pscustomobject]@{ Id = $node.GetAttribute('Id'); Executable = $node.GetAttribute('Executable') }
    })
    return _MsixBuildPsfConfig -Config $null -App $apps -Fixups $Fixups `
        -WorkingDirectory $WorkingDirectory -AppOptions $AppOptions | ConvertTo-Json -Depth 15
}

#endregion

#region --- PSF injection ---------------------------------------------------

# Written to the package as StartingScriptWrapper.ps1 when an Application has
# stopOnScriptError. PSF's launcher ignores the exit code of a script (its
# StartProcess returns success for any), so this wrapper stops the launcher.
# ASCII only: Windows PowerShell reads a file without a byte-order mark as ANSI.
$script:PsfStopOnErrorWrapper = @'
# The msix PowerShell module put this file here in place of the one of PSF.
# PSF's launcher runs the start and end scripts of the app through it, and does
# not look at the exit code. When a start script fails and config.json has
# stopOnScriptError for the app, this file stops the launcher, so that the app
# does not start, and tells the user.
param([Parameter(Mandatory = $true)] [string]$ScriptPathAndArguments)

try {
    Invoke-Expression $ScriptPathAndArguments
    $code = $LASTEXITCODE
} catch {
    Write-Host $_.Exception.Message
    $code = 774     # ERROR_ERRORS_ENCOUNTERED, as in PSF's own file
}
if (-not $code) { exit 0 }

try {
    $config = Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    $names = @($config.applications | Where-Object { $_.stopOnScriptError -and $_.startScript } |
        ForEach-Object { ($_.startScript.scriptPath -split '[\\/]')[-1] } |
        Where-Object { $ScriptPathAndArguments.Contains($_) })
    if ($names.Count -eq 0) { exit $code }

    $self = Get-CimInstance -ClassName Win32_Process -Filter "ProcessId = $PID"
    $launcher = Get-Process -Id $self.ParentProcessId
    if ($launcher.Name -notlike 'PsfLauncher*') { exit $code }
    Stop-Process -Id $launcher.Id -Force

    if ($config.enableReportError -ne $false) {
        $text = "The app did not start, because its start script '$($names[0])' failed with exit code $code."
        $null = (New-Object -ComObject WScript.Shell).Popup($text, 300, 'Package Support Framework', 16)
    }
} catch {
    Write-Host $_.Exception.Message
}
exit $code
'@

function _MsixTestPsfRuntime {
    <#
    Warns when PSF files in an unpacked package import Visual C++ runtime DLLs
    that the package does not hold. The launcher starts the app without them,
    but a fixup that needs them does not load, and nobody gets a message.
    Get-MsixVcRuntimeReference reads every program and DLL in the package; this
    reads the PSF files only.
    #>
    param(
        [Parameter(Mandatory)] [string]$Workspace,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [string[]]$PsfFile,
        [Parameter(Mandatory)] [xml]$Manifest
    )
    # Microsoft's framework package with these DLLs.
    if ($Manifest.SelectSingleNode("//*[local-name()='PackageDependency' and @Name='Microsoft.VCLibs.140.00.UWPDesktop']")) { return }

    $missing = @{}     # 'x64|msvcp140.dll' -> msvcp140.dll
    foreach ($file in @($PsfFile | Where-Object { $_ -like '*Fixup*.dll' })) {
        $path = Join-Path -Path $Workspace -ChildPath $file
        $names = @(_GetPeImports -Path $path | ForEach-Object { "$_".ToLowerInvariant() } | Where-Object { $script:KnownVcRuntimeDlls -contains $_ })
        if ($names.Count -eq 0) { continue }
        $architecture = _GetPeArchitecture -Path $path
        foreach ($name in $names) { $missing["$architecture|$name"] = $name }
    }
    if ($missing.Count -eq 0) { return }
    foreach ($file in @(Get-ChildItem -LiteralPath $Workspace -Recurse -File -Filter '*.dll' -ErrorAction SilentlyContinue)) {
        if ($missing.Values -contains $file.Name) { $missing.Remove("$(_GetPeArchitecture -Path $file.FullName)|$($file.Name.ToLowerInvariant())") }
    }
    $names = @($missing.Values | Sort-Object -Unique)
    if (@($names | Where-Object { $script:DebugVcRuntimeDlls -contains $_ }).Count -gt 0) {
        Write-MsixLog -Level Warning -Message "These PSF files are a debug build: their fixups load only on a PC with Visual Studio. Install-MsixPsfBinary -Force gets the release build."
    } elseif ($names.Count -gt 0) {
        Write-MsixLog -Level Warning -Message "The PSF fixups need $($names -join ', '), and the package does not hold them. On a PC without the Visual C++ redistributable the app starts without its fixups, and nobody gets a message. Add-MsixVcRuntimeBundle adds these files."
    }
}

function Add-MsixPsfV2 {
    <#
    .SYNOPSIS
        Injects the Package Support Framework into an MSIX package.

    .DESCRIPTION
        Unpacks the MSIX to an isolated workspace, copies PSF runtime files,
        generates a valid config.json, updates the AppxManifest to point each
        Application at the correct PsfLauncher, repacks, and re-signs.

        Every Application with an Executable gets its own launcher, 32-bit or
        64-bit to match its program. The PSF files go next to the programs, or
        in the package root when the programs are in different folders or the
        app has a config.json of its own (PSF would read that one). Only
        PsfRunDll32.exe and PsfRunDll64.exe always go in the root. In a
        package with several Applications, a Chromium-based one is left out
        with a warning: PSF breaks the start of such a program.

        On a package that already has PSF, the new settings are added to the
        existing config.json: fixups per DLL, start scripts, arguments and
        working directory per Application Id. Where both have a value, the new
        one is used.

        PSF's fixups need the Visual C++ runtime. Without it the app starts
        without its fixups, so a warning says when the package does not hold
        it. Add-MsixVcRuntimeBundle adds it.

    .PARAMETER PackagePath
        Path to the .msix file to modify (modified in-place).

    .PARAMETER Fixups
        One or more fixup config hashtables from New-MsixPsf*Config helpers.
        They load in the program of every Application.

        For another program that the app starts, add its name without .exe as
        'process': $fixup['process'] = 'helper'. PSF reads it as a regular
        expression for the whole name. The first expression that matches a
        program decides which of these fixups it gets.

    .PARAMETER PsfSourcePath
        Override the folder containing PSF binaries (PsfLauncher*.exe, etc.).
        Defaults to the 'psf' subfolder under the module tools root.

    .PARAMETER WorkingDirectory
        Optional package-relative working directory written to config.json, for
        every Application. New-MsixPsfArgument sets it for one.

    .PARAMETER AppOptions
        Hashtables produced by New-MsixPsfArgument or
        New-MsixPsfStartScriptConfig. Merged into the matching application
        entry in config.json by AppId. Another setting of PSF's launcher goes in
        a hashtable with the Application's id, such as
        @{ id = 'App'; terminateChildren = $true }.

    .PARAMETER AdditionalFiles
        Extra files to copy into the package before repack, next to the first
        Application's program (e.g. a .ps1 referenced by a startScript, a .lnk,
        icon files). A start script can be named by its file name alone.

    .PARAMETER OutputPath
        Write the repacked package here instead of overwriting -PackagePath.

    .PARAMETER SkipSigning
        Skip the final signing step. Use when chaining multiple PSF /
        manifest mutations and signing only at the very end with
        Invoke-MsixSigning. Alias: -NoSign.

    .PARAMETER Pfx
        Path to PFX certificate for signing. Omit to sign with the publisher's
        certificate from the certificate store.

    .PARAMETER PfxPassword
        SecureString password for the PFX file (required when -Pfx is
        specified).

    .PARAMETER UnsignedOutputPath
        If signing fails, preserve the unsigned scratch package at this path
        for inspection. The user's -PackagePath is left byte-equal to before
        the call in this scenario.

    .EXAMPLE
        # File-redirection fixup: redirect log writes to a package-relative folder
        $fixup = New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log'
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fixup) `
            -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # Chain multiple typed builders, stack fixups, sign once at the end
        $fr   = New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log'
        $env  = New-MsixPsfEnvVarConfig -Variables @{ MY_VAR = 'value' }
        $wait = New-MsixPsfWaitForDebuggerConfig
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fr, $env, $wait) `
            -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # Start-script flow: copy the script in via -AdditionalFiles and
        # bind it through New-MsixPsfStartScriptConfig
        $script = New-MsixPsfStartScriptConfig -AppId 'App' `
            -ScriptPath 'createshortcut.ps1' -RunOnce -WaitForScriptToFinish `
            -ExecutionPolicy RemoteSigned
        $fixup  = New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log'
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fixup) `
            -AppOptions @($script) `
            -AdditionalFiles @('C:\src\createshortcut.ps1') `
            -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # Stage 1 of a chained mutation: skip signing now, sign at the end
        Add-MsixPsfV2 -PackagePath app.msix -Fixups @($fixup) -SkipSigning
        # ... more manifest edits ...
        Invoke-MsixSigning -PackagePath app.msix -Pfx cert.pfx -PfxPassword $pw

    .NOTES
        Idempotent: re-running with the same settings changes nothing in
        config.json, and an Application that already starts PsfLauncher keeps
        its launcher and its program.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        # Empty is allowed: a script-only PSF injection (startScript via
        # -AppOptions, e.g. Add-MsixStandardScript) needs the launcher +
        # config.json but no fixup DLLs.
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [hashtable[]]$Fixups,
        [string]$PsfSourcePath,
        [string]$WorkingDirectory,
        [hashtable[]]$AppOptions,
        [string[]]$AdditionalFiles,        # extra files to copy into the package (e.g. a startScript .ps1)
        # Output path for dry-run mode. If set, the modified package is written
        # there instead of overwriting -PackagePath. Useful for staged pipelines.
        [string]$OutputPath,
        # If $true, the repacked output is NOT signed. Use this when chaining
        # multiple PSF / manifest mutations and signing only at the very end.
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword,
        [string]$UnsignedOutputPath
    )

    $toolsRoot = Get-MsixToolsRoot
    if (-not $PsfSourcePath) { $PsfSourcePath = Join-Path -Path $toolsRoot -ChildPath 'psf' }

    $fileinfo     = Get-Item -LiteralPath $PackagePath
    $repackTarget = if ($OutputPath) { $OutputPath } else { $fileinfo.FullName }
    $workspace    = New-MsixWorkspace -PackageName $fileinfo.BaseName

    try {
        Write-MsixLog -Level Info -Message "Unpacking: $($fileinfo.FullName)"
        $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('unpack', '/p', $fileinfo.FullName, '/d', $workspace, '/o')
        Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx unpack'

        $null = Test-MsixManifest -Path "$workspace\AppxManifest.xml"
        [xml]$manifest = Get-MsixManifest -Path "$workspace\AppxManifest.xml"

        # --- Work out the whole change first; nothing is written yet ---
        $layout    = _MsixGetPsfLayout -Workspace $workspace -Manifest $manifest
        $psfPrefix = if ($layout.Folder) { "$($layout.Folder)\" } else { '' }
        $newApps   = @($layout.Apps | Where-Object { -not $_.Launcher })

        # One launcher per Application: PsfLauncher64.exe, then PsfLauncher64_2.exe, ...
        $launchers = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($app in $layout.Apps) { if ($app.Launcher) { [void]$launchers.Add($app.Launcher) } }
        foreach ($app in $newApps) {
            $number = 1
            do {
                $suffix = if ($number -gt 1) { "_$number" } else { '' }
                $app.Launcher = "${psfPrefix}PsfLauncher$($app.Bits)$suffix.exe"
                $number++
            } until ($launchers.Add($app.Launcher))
        }

        # The PSF files, as package path -> file name in $PsfSourcePath. Files a
        # package already has are replaced too, so they are all one version.
        $psfFiles = [ordered]@{}
        foreach ($app in $layout.Apps) {
            $bits = if ($app.Launcher -match 'PsfLauncher(32|64)') { $Matches[1] } else { $app.Bits }
            $psfFiles[$app.Launcher] = "PsfLauncher$bits.exe"
            # The launcher itself loads the runtime from its own folder.
            $psfFiles[($app.Launcher -replace '[^\\]*$', '') + "PsfRuntime$bits.dll"] = "PsfRuntime$bits.dll"
        }
        $programBits = @($layout.Apps | ForEach-Object { $_.Bits } | Sort-Object -Unique)
        $named = @($Fixups | Where-Object { $_ -and $_['process'] -and $_['dll'] } | ForEach-Object { [string]$_['process'] } | Select-Object -Unique)
        if ($named.Count -gt 0) {
            # The other programs that get fixups may need the other build of PSF.
            $programs = @(Get-ChildItem -LiteralPath $workspace -Recurse -File -Filter '*.exe' -ErrorAction SilentlyContinue)
            foreach ($pattern in $named) {
                $hits = @($programs | Where-Object { _MsixTestPsfProcessPattern -Pattern $pattern -Name $_.BaseName })
                if ($hits.Count -eq 0) { Write-MsixLog -Level Warning -Message "No program in the package has a name that matches '$pattern', so the fixups for it do nothing." }
                $programBits += @($hits | ForEach-Object { _MsixGetPsfBitness -Path $_.FullName -RelativePath $_.FullName.Substring($workspace.Length + 1) -PackageArchitecture $layout.Architecture })
            }
            $programBits = @($programBits | Sort-Object -Unique)
        }
        foreach ($bits in $programBits) {
            $psfFiles["${psfPrefix}PsfRuntime$bits.dll"] = "PsfRuntime$bits.dll"
            # Through this file a 64-bit program starts a 32-bit one, and the
            # other way round. It belongs in the package root: a copy in another
            # folder is started by its name alone, and Windows does not find it.
            $psfFiles["PsfRunDll$bits.exe"] = "PsfRunDll$bits.exe"
        }
        foreach ($name in @($psfFiles.Values | Sort-Object -Unique)) {
            if (Test-Path -LiteralPath (Join-Path -Path $PsfSourcePath -ChildPath $name) -PathType Leaf) { continue }
            if ($newApps.Count -gt 0 -and $name -notlike 'PsfRunDll*') {
                throw "PSF file '$name' is not in '$PsfSourcePath', and the app cannot start without it. Run Install-MsixPsfBinary, or pass -PsfSourcePath."
            }
            Write-MsixLog -Level Warning -Message "PSF runtime not found: $(Join-Path -Path $PsfSourcePath -ChildPath $name)"
            foreach ($target in @($psfFiles.Keys | Where-Object { $psfFiles[$_] -eq $name })) { $psfFiles.Remove($target) }
        }

        # Extra files (a start script, a .lnk, icons) go next to the first program.
        $programFolder = _MsixGetPsfProgramFolder -Executable $layout.Apps[0].Executable -Default $layout.Folder
        $extraFiles = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        $extraSources = @(foreach ($extra in @($AdditionalFiles)) {
            if (-not $extra) { continue }
            if (-not (Test-Path -LiteralPath $extra)) {
                Write-MsixLog -Level Warning -Message "Additional file not found: $extra"
                continue
            }
            [void]$extraFiles.Add("$programFolder\$([IO.Path]::GetFileName($extra))".TrimStart('\'))
            $extra
        })

        # --- config.json ---
        $config = _MsixBuildPsfConfig -Config $layout.Config -App $layout.Apps -Fixups $Fixups `
                      -WorkingDirectory $WorkingDirectory -AppOptions $AppOptions
        if ($programBits -contains 32) { _MsixAddPsf32BitRule -Config $config }
        $hasScript = $false
        $stopsOnError = $false
        foreach ($app in $layout.Apps) {
            $entry = $config['applications'] | Where-Object { $_['id'] -eq $app.Id } | Select-Object -First 1
            foreach ($kind in 'startScript', 'endScript') {
                $block = $entry[$kind]
                if (-not $block -or -not $block['scriptPath']) { continue }
                $hasScript = $true
                if ($kind -eq 'startScript' -and $entry['stopOnScriptError']) { $stopsOnError = $true }
                if (-not $entry['scriptExecutionMode']) {
                    Write-MsixLog -Level Warning -Message "The $kind of Application '$($app.Id)' runs only on PCs that allow scripts. Windows clients do not by default: the app then starts without it, and nobody gets a message. New-MsixPsfStartScriptConfig -ExecutionPolicy RemoteSigned lets it run."
                }
                $block['scriptPath'] = _MsixResolvePsfScriptPath -Workspace $workspace -ScriptPath $block['scriptPath'] `
                    -WorkingDirectory $entry['workingDirectory'] -PackageFile $extraFiles `
                    -Folder $programFolder, (_MsixGetPsfProgramFolder -Executable $app.Executable -Default $layout.Folder)
            }
        }

        # The launcher runs every script through this wrapper. PSF's own does not
        # stop the app when a script fails; that needs the module's, written below.
        if ($hasScript -and -not $stopsOnError) {
            if (Test-Path -LiteralPath (Join-Path -Path $PsfSourcePath -ChildPath 'StartingScriptWrapper.ps1') -PathType Leaf) {
                $psfFiles["${psfPrefix}StartingScriptWrapper.ps1"] = 'StartingScriptWrapper.ps1'
            } else {
                Write-MsixLog -Level Warning -Message "StartingScriptWrapper.ps1 not found in $PsfSourcePath"
            }
        }

        # --- Fixup DLLs, for every bitness the programs need ---
        # They keep the 32/64 in their name; config.json has the path without it,
        # as PSF puts it in itself. With only a name PSF looks in every folder of
        # the package, also when FileRedirectionFixup is active already. For that
        # search, VFS\Common AppData also holds what is in C:\ProgramData. With the
        # manifest setting of Set-MsixInstalledLocationVirtualization it ends in an
        # error there, and the app does not start (measured with v2026.07.01).
        $oldFiles = [System.Collections.Generic.List[string]]::new()
        $allFixups  = @($config['processes'] | ForEach-Object { $_['fixups'] } | Where-Object { $_ })
        $fixupBases = @($allFixups | ForEach-Object { _MsixGetPsfFixupBaseName -Dll $_['dll'] } | Sort-Object -Unique)
        foreach ($base in $fixupBases) {
            $found = $false
            foreach ($bits in $programBits) {
                if (Test-Path -LiteralPath (Join-Path -Path $PsfSourcePath -ChildPath "$base$bits.dll") -PathType Leaf) {
                    $psfFiles["$psfPrefix$base$bits.dll"] = "$base$bits.dll"
                    # Module versions before 0.75.7 dropped the 32/64. PSF would still load that copy first.
                    $oldFiles.Add("$psfPrefix$base.dll")
                } elseif (Test-Path -LiteralPath (Join-Path -Path $PsfSourcePath -ChildPath "$base.dll") -PathType Leaf) {
                    $psfFiles["$psfPrefix$base.dll"] = "$base.dll"
                } else {
                    Write-MsixLog -Level Warning -Message "Fixup DLL not found: $(Join-Path -Path $PsfSourcePath -ChildPath "$base$bits.dll")"
                    continue
                }
                $found = $true
            }
            if (-not $found) { continue }
            foreach ($fixup in $allFixups) {
                if ((_MsixGetPsfFixupBaseName -Dll $fixup['dll']) -eq $base) { $fixup['dll'] = "$psfPrefix$base.dll" }
            }
        }

        $configPath = [IO.Path]::Combine($workspace, $layout.Folder, 'config.json')
        $configJson = $config | ConvertTo-Json -Depth 15
        _MsixAssertPsfConfig -Json $configJson

        if ($psfPrefix) {
            # Module versions before 0.75.10 put these next to the program.
            foreach ($name in @($psfFiles.Values | Where-Object { $_ -like 'PsfRunDll*' })) { $oldFiles.Add("$psfPrefix$name") }
        }

        $names = "Application $(@($layout.Apps | ForEach-Object { "'$($_.Id)'" }) -join ', ')"
        $what  = if ($fixupBases.Count -gt 0) { "$($fixupBases -join ', ')" } else { 'no fixups' }
        if (-not $PSCmdlet.ShouldProcess($repackTarget, "Add PSF ($what) to $names")) { return }

        # --- Write the files ---
        foreach ($target in @($psfFiles.Keys)) {
            Copy-Item -LiteralPath (Join-Path -Path $PsfSourcePath -ChildPath $psfFiles[$target]) `
                      -Destination (Join-Path -Path $workspace -ChildPath $target) -Force -Confirm:$false
            Write-MsixLog -Level Debug -Message "Copied: $target"
        }
        foreach ($old in $oldFiles) {
            $path = Join-Path -Path $workspace -ChildPath $old
            if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force -Confirm:$false }
        }
        if ($stopsOnError) {
            _MsixWriteUtf8 -Path (Join-Path -Path $workspace -ChildPath "${psfPrefix}StartingScriptWrapper.ps1") -Text $script:PsfStopOnErrorWrapper
        }
        foreach ($extra in $extraSources) {
            Copy-Item -LiteralPath $extra -Destination ([IO.Path]::Combine($workspace, $programFolder)) -Force -Confirm:$false
            Write-MsixLog -Level Debug -Message "Extra file copied: $extra"
        }

        if ($configJson -match '"base":\s*"/?VFS[/\\]' -and -not (Test-Path -LiteralPath (Join-Path -Path $workspace -ChildPath 'VFS'))) {
            $null = New-Item -Path (Join-Path -Path $workspace -ChildPath 'VFS') -ItemType Directory -Confirm:$false
            _MsixWriteUtf8 -Path (Join-Path -Path $workspace -ChildPath $script:PsfVfsFile) -Text 'The Package Support Framework needs this folder.'
        }

        # No BOM: the PSF runtime parses this at every app launch, and
        # '-Encoding utf8' emitted a BOM on 5.1 but not 7 (issue #146).
        _MsixWriteUtf8 -Path $configPath -Text $configJson
        if ($layout.ConfigPath) {
            if ($layout.ConfigPath -ne $configPath) { Remove-Item -LiteralPath $layout.ConfigPath -Force -Confirm:$false }
            Write-MsixLog -Level Info -Message "PSF config merged (added to existing config): $configPath"
        } else {
            Write-MsixLog -Level Info -Message "PSF config written: $configPath"
        }

        # --- Manifest: each new Application starts its launcher ---
        foreach ($app in $newApps) {
            $app.Node.SetAttribute('Executable', $app.Launcher)
            Write-MsixLog -Level Info -Message "Application '$($app.Id)' starts '$($app.Executable)' through $($app.Launcher)"

            # Note: we intentionally do NOT touch any existing
            # windows.appExecutionAlias extension here. The alias
            # inherits its launch target from the parent Application's
            # Executable attribute when the Extension itself omits
            # Executable/EntryPoint. Setting Executable on the alias
            # Extension without also setting EntryPoint is a schema
            # violation ("The attribute EntryPoint must be specified
            # if the attribute Executable on the Extension element is
            # specified"). An earlier sync block set only Executable
            # and produced exactly that MakeAppx error every time PSF
            # ran on a package that already had an alias declared
            # (e.g. one added by Invoke-MsixAutoFixFromAnalysis's
            # AppExecutionAlias stage).
        }
        if ($newApps.Count -gt 0) { Save-MsixManifest -Manifest $manifest -Path "$workspace\AppxManifest.xml" }

        _MsixTestPsfRuntime -Workspace $workspace -PsfFile @($psfFiles.Keys) -Manifest $manifest

        # --- Atomic repack-sign-move (issue #40) ---
        # Pack to a scratch path, sign at scratch, Move-Item to the target
        # only on success. A signing failure must NEVER leave the user with
        # an unsigned modified copy of their signed package.
        $scratch = Join-Path -Path $env:TEMP -ChildPath ("msix-psfv2-{0}{1}" -f ([guid]::NewGuid().ToString('N').Substring(0,8)), ([System.IO.Path]::GetExtension($repackTarget)))
        Write-MsixLog -Level Info -Message "Repacking (via scratch): $repackTarget"
        $packOk = $false
        try {
            $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('pack', '/p', $scratch, '/d', $workspace, '/o')
            Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx pack'
            $packOk = $true
            if ($SkipSigning) {
                Write-MsixLog -Level Info -Message "Skipping signing (use Invoke-MsixSigning later, or chain another PSF call)."
            } else {
                _MsixSignPackage -PackagePath $scratch -Pfx $Pfx -PfxPassword $PfxPassword
            }
            Move-Item -LiteralPath $scratch -Destination $repackTarget -Force -Confirm:$false
        } catch {
            if ($packOk -and $UnsignedOutputPath) {
                _MsixPreserveUnsigned -Scratch $scratch -Destination $UnsignedOutputPath
            }
            throw
        } finally {
            _MsixRemoveScratch -Path $scratch
        }

    } finally {
        _MsixRemoveScratch -Path $workspace
    }
}

#endregion

#region PSF config lookup and layout ------------------------------------------

function _MsixTestPsfLauncherPath {
    # Whether a manifest Executable is a PSF launcher: PsfLauncher64.exe,
    # PsfLauncher32.exe or a numbered copy for a further Application
    # (PsfLauncher64_2.exe), in a folder or at the package root.
    [OutputType([bool])]
    param([string]$Path)
    return $Path -match '(?:^|[\\/])PsfLauncher\d*(?:_\d+)?\.exe$'
}

function _MsixReadPsfConfig {
    # The parsed config.json when it is one of PSF's: an 'applications' list
    # with an id and an executable. $null for any other file: many apps have a
    # config.json of their own.
    param([string]$Path)
    # ReadAllText, not Get-Content: Windows PowerShell 5.1 reads UTF-8 without
    # a byte-order mark as ANSI, and this text is written back on a merge.
    try { $config = [IO.File]::ReadAllText($Path) | ConvertFrom-Json -ErrorAction Stop } catch { return $null }
    if (-not $config -or -not $config.PSObject.Properties['applications']) { return $null }
    if (-not @($config.applications | Where-Object { $_ -and $_.id -and $_.executable }).Count) { return $null }
    return $config
}

function _MsixFindPsfConfig {
    <#
    The PSF config.json that maps an Application to its real program: Path,
    Config (parsed) and Entry (its applications[] item), or $null when no
    config does. Looks where PSF looks, in the same order: the package root,
    the launcher's folder, then any other folder. PSF takes the first
    config.json it finds; a file that is not a PSF config is skipped here.
    #>
    [OutputType([pscustomobject])]
    param(
        [string]$Workspace,
        [string]$LauncherPath,
        [string]$AppId
    )
    if (-not $Workspace -or -not $AppId -or -not (Test-Path -LiteralPath $Workspace -PathType Container)) { return $null }

    $launcher = _MsixNormalizePackagePath -Path $LauncherPath
    $launcherDir = ''
    if ($launcher) { $launcherDir = [IO.Path]::GetDirectoryName($launcher) }

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($place in 'direct', 'anywhere') {
        $paths = if ($place -eq 'direct') {
            [IO.Path]::Combine($Workspace, 'config.json')
            [IO.Path]::Combine($Workspace, $launcherDir, 'config.json')
        } else {
            Get-ChildItem -LiteralPath $Workspace -Recurse -File -Filter 'config.json' -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName }
        }
        foreach ($path in @($paths)) {
            if (-not $seen.Add($path) -or -not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            $config = _MsixReadPsfConfig -Path $path
            if (-not $config) { continue }
            $entry = @($config.applications) | Where-Object { $_ -and [string]$_.id -eq $AppId -and $_.executable } | Select-Object -First 1
            if ($entry) { return [pscustomobject]@{ Path = $path; Config = $config; Entry = $entry } }
        }
    }
    return $null
}

function _MsixGetPsfTargetExecutable {
    <#
    The program a PSF launcher starts for one Application, from the package's
    PSF config.json (applications[].id -> .executable), as a package-relative
    path with backslashes, or $null when no config maps the Application.
    #>
    [OutputType([string])]
    param(
        [string]$Workspace,
        [string]$LauncherPath,
        [string]$AppId
    )
    $found = _MsixFindPsfConfig -Workspace $Workspace -LauncherPath $LauncherPath -AppId $AppId
    if (-not $found) { return $null }
    return ([string]$found.Entry.executable).Replace('/', '\')
}

function _MsixGetApplicationProgram {
    # The program an Application element starts, as a package-relative path with
    # backslashes: its Executable, or the target behind a PSF launcher.
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string]$Workspace,
        [Parameter(Mandatory)] [System.Xml.XmlElement]$Application
    )
    $program = _MsixNormalizePackagePath -Path $Application.GetAttribute('Executable')
    if ($program -and (_MsixTestPsfLauncherPath -Path $program)) {
        $target = _MsixGetPsfTargetExecutable -Workspace $Workspace -LauncherPath $program -AppId $Application.GetAttribute('Id')
        if ($target) { $program = $target }
    }
    return $program
}

function _MsixTestAnyCpuProgram {
    # Whether a 32-bit exe is a .NET program that runs as 64-bit on 64-bit
    # Windows: IL only, built as AnyCPU without 'Prefer 32-bit'.
    [OutputType([bool])]
    param([string]$Path)
    $reader = $null
    try {
        $reader = [IO.BinaryReader]::new([IO.File]::Open($Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite))
        $stream = $reader.BaseStream
        $stream.Position = 0x3C
        $pe = [long]$reader.ReadUInt32()
        $stream.Position = $pe + 6
        $sections = [int]$reader.ReadUInt16()
        $stream.Position = $pe + 20
        $optional = $pe + 24
        $table = $optional + [long]$reader.ReadUInt16()
        $stream.Position = $optional
        if ($reader.ReadUInt16() -ne 0x10B) { return $false }        # PE32 only
        $stream.Position = $optional + 96 + 8 * 14                   # data directory 14: the CLR header
        $clr = [long]$reader.ReadUInt32()
        if ($clr -eq 0) { return $false }
        for ($i = 0; $i -lt $sections; $i++) {
            $stream.Position = $table + 40 * $i + 8
            $virtualSize = [long]$reader.ReadUInt32()
            $address     = [long]$reader.ReadUInt32()
            $rawSize     = [long]$reader.ReadUInt32()
            $raw         = [long]$reader.ReadUInt32()
            if ($clr -lt $address -or $clr -ge $address + [math]::Max($virtualSize, $rawSize)) { continue }
            $stream.Position = $raw + ($clr - $address) + 16
            $flags = [long]$reader.ReadUInt32()
            # 0x1 = IL only. 0x2 = 32-bit required, also set for 'Prefer 32-bit'.
            return [bool](($flags -band 0x1) -and -not ($flags -band 0x2))
        }
        return $false
    } catch {
        return $false
    } finally {
        if ($reader) { $reader.Dispose() }
    }
}

function _MsixGetPsfBitness {
    <#
    '64' or '32': the PSF build a program needs. PSF loads into the program's
    own process, so its files must match the program, whatever folder it is in.
    An exe that cannot be read as one falls back to the package's
    ProcessorArchitecture and, for a neutral package, to the folder name.
    #>
    [OutputType([string])]
    param([string]$Path, [string]$RelativePath, [string]$PackageArchitecture)
    switch (_GetPeArchitecture -Path $Path) {
        'x64'   { return '64' }
        'x86'   { if (_MsixTestAnyCpuProgram -Path $Path) { return '64' } else { return '32' } }
        'arm64' {
            Write-MsixLog -Level Warning -Message "'$RelativePath' is an ARM64 program. PSF has no ARM64 files, so its fixups cannot load in it."
            return '64'
        }
    }
    if ($PackageArchitecture -in 'x64', 'arm64') { return '64' }
    if ($PackageArchitecture -in 'x86', 'arm')   { return '32' }
    if ($RelativePath -match 'x64') { return '64' }
    return '32'
}

function _MsixGetPsfLayout {
    <#
    How PSF fits in an unpacked package. Works it out before anything is
    written, and throws when PSF cannot work in the package.

      Apps        one object per Application to run through PSF: Node, Id,
                  Executable (the real program, package-relative), Launcher
                  (the PSF launcher it already has, or $null) and Bits
      Architecture  the package's ProcessorArchitecture
      Folder      the package folder for config.json and new PSF files ('' = root)
      Config      the PSF config.json the package already has, parsed, or $null
      ConfigPath  the full path of that file, or $null

    Where the files go matters: PSF reads the config.json at the package root,
    else the one in the running program's folder, else the first one it finds
    anywhere, without checking that the file is its own. So they go in the
    programs' folder only when all programs share one and the app itself has
    no config.json in the package; otherwise they go in the package root.
    #>
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string]$Workspace,
        [Parameter(Mandatory)] [xml]$Manifest
    )

    $architecture = ''
    $identity = $Manifest.SelectSingleNode("/*[local-name()='Package']/*[local-name()='Identity']")
    if ($identity) { $architecture = $identity.GetAttribute('ProcessorArchitecture') }

    $existing = $null
    $apps = [System.Collections.Generic.List[object]]::new()
    foreach ($node in @(Get-MsixManifestApplication -Manifest $Manifest -All)) {
        $exe = _MsixNormalizePackagePath -Path $node.GetAttribute('Executable')
        if (-not $exe) { continue }     # runs in another package's program: nothing for PSF to start
        $id = $node.GetAttribute('Id')
        $launcher = $null
        if (_MsixTestPsfLauncherPath -Path $exe) {
            $found = _MsixFindPsfConfig -Workspace $Workspace -LauncherPath $exe -AppId $id
            if (-not $found) {
                throw "Application '$id' starts the PSF launcher '$exe', but no config.json in the package says which program that launcher runs. Add the missing config.json entry, or point the Application at its own program, and try again."
            }
            if ($existing -and $existing.Path -ne $found.Path) {
                throw "The package has more than one PSF config.json ('$($existing.Path.Substring($Workspace.Length).TrimStart('\'))' and '$($found.Path.Substring($Workspace.Length).TrimStart('\'))'). Combine them into one at the package root, and try again."
            }
            $existing = $found
            $launcher = $exe
            $exe = ([string]$found.Entry.executable).Replace('/', '\')
        }
        $apps.Add([pscustomobject]@{
            Node       = $node
            Id         = $id
            Executable = $exe
            Launcher   = $launcher
            Bits       = _MsixGetPsfBitness -Path (Join-Path -Path $Workspace -ChildPath $exe) -RelativePath $exe -PackageArchitecture $architecture
        })
    }
    if ($apps.Count -eq 0) { throw 'No Application in the package has an Executable, so there is no program for PSF to start.' }

    # A Chromium-based program next to others is left alone: PSF slows it down
    # or breaks its start (see _MsixFindChromiumMarker). When it is all there
    # is, the caller asked for exactly that.
    if ($apps.Count -gt 1 -and @($apps | Where-Object { -not $_.Launcher }).Count -gt 0) {
        $payload = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($file in @(Get-ChildItem -LiteralPath $Workspace -Recurse -File -Force -ErrorAction SilentlyContinue)) {
            [void]$payload.Add($file.FullName.Substring($Workspace.Length).TrimStart('\'))
        }
        $chromium = @($apps | Where-Object { -not $_.Launcher -and (_MsixFindChromiumMarker -Payload $payload -Executable $_.Executable) })
        if ($chromium.Count -gt 0 -and $chromium.Count -lt $apps.Count) {
            foreach ($app in $chromium) {
                Write-MsixLog -Level Warning -Message "Application '$($app.Id)' runs without PSF: '$($app.Executable)' is Chromium-based, and PSF slows down or breaks the start of such a program."
                [void]$apps.Remove($app)
            }
        }
    }

    $folderOf = { param($path) $at = $path.LastIndexOf('\'); if ($at -lt 0) { '' } else { $path.Substring(0, $at) } }
    if ($existing) {
        $folder = & $folderOf $existing.Path.Substring($Workspace.Length).TrimStart('\')
        $others = @($apps | Where-Object { -not $_.Launcher -and (& $folderOf $_.Executable) -ne $folder })
        if ($others.Count -gt 0) { $folder = '' }
    } else {
        $folders = @($apps | ForEach-Object { & $folderOf $_.Executable } | Sort-Object -Unique)
        $folder = if ($folders.Count -eq 1) { $folders[0] } else { '' }
        $foreign = @(Get-ChildItem -LiteralPath $Workspace -Recurse -File -Filter 'config.json' -ErrorAction SilentlyContinue |
            Where-Object { -not (_MsixReadPsfConfig -Path $_.FullName) })
        if ($foreign.Count -gt 0) { $folder = '' }
    }
    # PSF reads a config.json at the root first, wherever its own files are.
    $rootConfig = Join-Path -Path $Workspace -ChildPath 'config.json'
    if (Test-Path -LiteralPath $rootConfig -PathType Leaf) {
        if (-not (_MsixReadPsfConfig -Path $rootConfig)) {
            throw "The app has its own config.json in the package's root folder. PSF would read that file instead of its own, and the app would not start. PSF cannot be added to this package as it is."
        }
        $folder = ''
    }

    return [pscustomobject]@{
        Apps         = $apps.ToArray()
        Architecture = $architecture
        Folder       = $folder
        Config       = if ($existing) { $existing.Config } else { $null }
        ConfigPath   = if ($existing) { $existing.Path }   else { $null }
    }
}

function _MsixGetPsfProgramFolder {
    # The package folder a program is in ('' = root). PSF can also start a
    # program outside the package (C:\..., %windir%\..., a URL): -Default then.
    [OutputType([string])]
    param([string]$Executable, [string]$Default)
    if ($Executable -match '[:%]' -or $Executable -match '^\\') { return $Default }
    return $Executable -replace '\\?[^\\]*$', ''
}

function _MsixTestPackageFile {
    # Whether a package-relative path is a file in the unpacked package, or one
    # of the files that are about to be added to it.
    [OutputType([bool])]
    param(
        [string]$Workspace,
        [System.Collections.Generic.HashSet[string]]$PackageFile,
        [string]$Path
    )
    return $PackageFile.Contains($Path) -or (Test-Path -LiteralPath (Join-Path -Path $Workspace -ChildPath $Path) -PathType Leaf)
}

function _MsixResolvePsfScriptPath {
    <#
    A start or end script's scriptPath in the form the launcher finds. The
    launcher looks for it in the Application's working directory (the package
    root without one) and nowhere else, and does not start the app when it is
    not there. A script that was only named, or given relative to the program,
    is therefore written as a path from the package root.

    -Folder lists the package folders a bare file name may be in. -PackageFile
    holds the package-relative paths of files that are about to be added, so
    the answer is the same in a -WhatIf run.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [string]$Workspace,
        [Parameter(Mandatory)] [string]$ScriptPath,
        [string]$WorkingDirectory,
        [AllowEmptyCollection()] [AllowEmptyString()] [string[]]$Folder,
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]]$PackageFile
    )
    # A variable PSF fills in itself, or a path outside the package.
    if ($ScriptPath -match '%' -or $ScriptPath -match '^(?:[A-Za-z]:|\\\\)') { return $ScriptPath }

    $inPackage = @{ Workspace = $Workspace; PackageFile = $PackageFile }
    $wanted = _MsixNormalizePackagePath -Path $ScriptPath
    $work   = _MsixNormalizePackagePath -Path $WorkingDirectory
    if (-not $wanted) { return $ScriptPath }
    if ($work -and $work -notmatch '%|:') {
        if (_MsixTestPackageFile @inPackage -Path "$($work.TrimEnd('\'))\$wanted") { return $ScriptPath }
    } elseif (-not $work -and (_MsixTestPackageFile @inPackage -Path $wanted)) {
        return $ScriptPath
    }
    foreach ($path in @($wanted) + @(foreach ($item in @($Folder)) { "$item\$wanted".TrimStart('\') })) {
        if (-not (_MsixTestPackageFile @inPackage -Path $path)) { continue }
        if ($work) { return "%MsixPackageRoot%\$path" }
        return $path
    }
    Write-MsixLog -Level Warning -Message "PSF script '$ScriptPath' is not in the package. The PSF launcher does not start the app without it: add the file with -AdditionalFiles, or correct the path."
    return $ScriptPath
}

#endregion

#region Chromium-based targets (no PSF) ---------------------------------------
# PSF's runtime does not work inside Chromium-based apps (Chrome, Edge, Opera,
# Brave, Electron, CEF): their sandboxed child processes (renderer, GPU,
# utility) refuse the injected third-party DLLs. Launch-tested on a captured
# Chrome: with PSF the window took 50.5 s and 74 s CPU and one chrome.exe
# exited 0x1; without PSF it took 9.3 s and 26 s CPU and every process exited
# 0x0. The auto-fix stages therefore leave PSF out for such a target.

# A strong marker alone identifies a Chromium-based executable; a V8 snapshot
# counts only next to Chromium's ICU data file (icudtl.dat).
$script:MsixChromiumStrongMarkers   = @('chrome_elf.dll', 'msedge_elf.dll', 'libcef.dll', 'resources\app.asar')
$script:MsixChromiumSnapshotMarkers = @('v8_context_snapshot.bin', 'snapshot_blob.bin')

function _MsixFindChromiumMarker {
    <#
    The marker file (package-relative) that shows a package executable is
    Chromium-based, or $null. Looks in the executable's own folder and in its
    version-named subfolders: Chrome and Edge keep everything but chrome.exe /
    msedge.exe in Application\<version>\, Squirrel-installed Electron apps
    (Figma, Slack, ...) in app-<version>\ next to a stub launcher.
    -Payload is a case-insensitive set of the package's relative file paths.
    #>
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] [AllowEmptyCollection()] [System.Collections.Generic.HashSet[string]]$Payload,
        [string]$Executable
    )
    $exe = _MsixNormalizePackagePath -Path $Executable
    if (-not $exe) { return $null }
    $dir = [IO.Path]::GetDirectoryName($exe)
    $prefix = ''
    if ($dir) { $prefix = "$dir\" }

    $folders = [System.Collections.Generic.List[string]]::new()
    $folders.Add($prefix)
    $versionRx = '^' + [regex]::Escape($prefix) + '((?:app-)?\d+(?:\.\d+){1,3})\\[^\\]+'
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    foreach ($path in $Payload) {
        if ($path -match $versionRx -and $seen.Add($Matches[1])) { $folders.Add($prefix + $Matches[1] + '\') }
    }
    foreach ($folder in $folders) {
        foreach ($marker in $script:MsixChromiumStrongMarkers) {
            if ($Payload.Contains($folder + $marker)) { return $folder + $marker }
        }
        if ($Payload.Contains($folder + 'icudtl.dat')) {
            foreach ($marker in $script:MsixChromiumSnapshotMarkers) {
                if ($Payload.Contains($folder + $marker)) { return $folder + $marker }
            }
        }
    }
    return $null
}

function _MsixGetChromiumPsfTarget {
    <#
    When every program PSF would wrap is Chromium-based, returns AppId,
    Executable and Marker of the first one for the log; otherwise $null.
    Add-MsixPsfV2 itself leaves a Chromium-based Application out when the
    package has others, so a mixed package still gets its fixups. A package
    that already carries PSF (a PsfLauncher entry point or the PSF runtime in
    its payload) is left alone: $null. Reads only the zip directory and the
    manifest, and returns $null for a package path that does not exist.
    #>
    [OutputType([pscustomobject])]
    param([string]$PackagePath)
    if (-not $PackagePath -or -not (Test-Path -LiteralPath $PackagePath -PathType Leaf)) { return $null }
    try {
        $payload = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($file in @(_MsixGetPackagePayloadPath -PackagePath $PackagePath)) { [void]$payload.Add($file) }
        [xml]$manifest = Get-MsixManifest -Path $PackagePath
    } catch {
        Write-MsixLog -Level Debug -Message "Chromium check skipped for '$PackagePath': $($_.Exception.Message)"
        return $null
    }
    $apps = @(Get-MsixManifestApplication -Manifest $manifest -All | Where-Object { $null -ne $_ -and $_.GetAttribute('Executable') })
    if ($apps.Count -eq 0) { return $null }
    foreach ($app in $apps) {
        if (_MsixTestPsfLauncherPath -Path $app.GetAttribute('Executable')) { return $null }
    }
    foreach ($path in $payload) {
        if ([IO.Path]::GetFileName($path) -match '^(?:PsfRuntime\d*\.dll|PsfLauncher\d*(?:_\d+)?\.exe)$') { return $null }
    }
    $first = $null
    foreach ($app in $apps) {
        $marker = _MsixFindChromiumMarker -Payload $payload -Executable $app.GetAttribute('Executable')
        if (-not $marker) { return $null }
        if ($first) { continue }
        $first = [pscustomobject]@{
            AppId      = $app.GetAttribute('Id')
            Executable = $app.GetAttribute('Executable')
            Marker     = $marker
        }
    }
    return $first
}

function _MsixFormatChromiumPsfSkip {
    # The warning a stage logs when it leaves PSF out for a Chromium-based target.
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Stage, [Parameter(Mandatory)]$Target)
    return "${Stage}: not injecting PSF: Application '$($Target.AppId)' runs a Chromium-based executable ($($Target.Executable); found $($Target.Marker)). Chromium's sandboxed child processes (renderer, GPU, utility) don't take the injected PSF runtime, which slows or breaks the start."
}

#endregion

#region Remove PSF -----------------------------------------------------------

function Remove-MsixPsf {
    <#
    .SYNOPSIS
        Strips the Package Support Framework from a package: repoints each
        Application at its real executable and deletes the PSF payload.
        The inverse of Add-MsixPsfV2.

    .DESCRIPTION
        Reads config.json to discover the real target executable per
        application, sets Application@Executable back to it, then deletes the
        PSF payload files (PsfLauncher*, PsfRuntime*, PsfRunDll*, fixup DLLs,
        config.json and script wrappers). Repacks and re-signs.

        For a package that no longer needs PSF, for instance because a manifest
        setting does the same. App isolation (Add-MsixAppIsolation) does not need
        it: PSF also works in an AppContainer, except for file redirection.

        WARNING: every behaviour PSF provided disappears with it — file
        redirection, environment variables, start/end scripts, argument and
        working-directory overrides. The cmdlet logs a warning for each
        behaviour it detects in config.json so you know what you are giving up.

        Idempotent: a package without PSF is reported as a no-op.

    .PARAMETER PackagePath
        The .msix file to strip PSF from.

    .PARAMETER OutputPath
        Write the modified package here instead of overwriting -PackagePath.

    .PARAMETER SkipSigning
        Skip the signing pass. Alias: -NoSign.

    .PARAMETER Pfx
        Signing certificate (.pfx) path.

    .PARAMETER PfxPassword
        SecureString password for the .pfx.

    .PARAMETER UnsignedOutputPath
        If signing fails, preserve the unsigned scratch package here.

    .EXAMPLE
        # Strip PSF, then add the manifest setting that replaces it
        Remove-MsixPsf -PackagePath app.msix -SkipSigning
        Set-MsixInstalledLocationVirtualization -PackagePath app.msix -Pfx cert.pfx -PfxPassword $pw

    .OUTPUTS
        [pscustomobject] with ExecutablesRestored, FilesRemoved, Output — or
        $null when the package carries no PSF.

    .LINK
        https://github.com/TimMangan/MSIX-PackageSupportFramework
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '',
        Justification = 'ShouldProcess is invoked inside _MsixMutatePackage; PSSA cannot trace it through the scriptblock dispatch (issue #40).')]
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [string]$OutputPath,
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword,
        [string]$UnsignedOutputPath
    )

    $null = _MsixMutatePackage -PackagePath $PackagePath -Operation 'remove-psf' `
        -OutputPath $OutputPath -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword `
        -UnsignedOutputPath $UnsignedOutputPath `
        -NoChangeMessage 'No PSF payload found; nothing to remove.' `
        -Mutator {
            param($workspace)

            $manifestPath = Join-Path -Path $workspace -ChildPath 'AppxManifest.xml'
            [xml]$manifest = Get-MsixManifest -Path $manifestPath
            # Null-strip: a package with no <Applications> makes the property $null,
            # and @($null) is an array holding one $null whose .GetAttribute() throws.
            $applications = @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ })

            # ── What each Application really runs ─────────────────────────
            # Looked up for all of them before anything changes: with the PSF
            # files gone, an Application that still names the launcher does not
            # start. Either all of them can be restored, or PSF stays.
            $wrapped = @(foreach ($app in $applications) {
                $exe = $app.GetAttribute('Executable')
                if (-not (_MsixTestPsfLauncherPath -Path $exe)) { continue }
                $appId = $app.GetAttribute('Id')
                $found = _MsixFindPsfConfig -Workspace $workspace -LauncherPath $exe -AppId $appId
                if (-not $found) {
                    throw "Application '$appId' starts the PSF launcher '$exe', but no config.json in the package says which program that launcher runs. PSF was not removed."
                }
                $target = _MsixNormalizePackagePath -Path ([string]$found.Entry.executable)
                if (-not $target -or -not (Test-Path -LiteralPath (Join-Path -Path $workspace -ChildPath $target) -PathType Leaf)) {
                    throw "Application '$appId' runs '$($found.Entry.executable)' through PSF, and that is not a file in the package. PSF was not removed."
                }
                [pscustomobject]@{ Node = $app; Id = $appId; Launcher = $exe; Target = $target; Entry = $found.Entry }
            })

            # GUARD (issue #145). The payload delete below used to run
            # UNCONDITIONALLY with patterns as generic as 'config.json' and
            # '*Fixup*.dll' recursed over the entire package. A PSF-free app
            # shipping its own config.json (very common - Electron, .NET) had it
            # deleted; because deletions alone made the mutator report "changed",
            # the package was then repacked, signed and moved over the operator's
            # original, with exit code 0. The docs promise the opposite ("a
            # package without PSF is reported as a no-op").
            $psfBinaryRx = '^(PsfLauncher\d*(?:_\d+)?\.(exe|dll)|PsfRuntime\d*\.dll|PsfRunDll\d*\.(exe|dll)|StartingScriptWrapper\.ps1)$'
            $psfBinaries = @(Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue |
                Where-Object { $_.Name -match $psfBinaryRx })

            # No PsfLauncher entry point AND no PSF runtime binaries => not a PSF
            # package. Touch nothing; _MsixMutatePackage reports the no-op and
            # leaves the operator's file byte-identical.
            if ($wrapped.Count -eq 0 -and $psfBinaries.Count -eq 0) { return $null }

            # PSF's own config.json: one that names an Application of this
            # package. Any other config.json is the app's, and stays.
            $appIds = @($applications | ForEach-Object { $_.GetAttribute('Id') })
            $psfConfigs = @(foreach ($file in @(Get-ChildItem -LiteralPath $workspace -Recurse -File -Filter 'config.json' -ErrorAction SilentlyContinue)) {
                $config = _MsixReadPsfConfig -Path $file.FullName
                if ($config -and @($config.applications | Where-Object { $_.id -in $appIds }).Count -gt 0) {
                    [pscustomobject]@{ Path = $file.FullName; Config = $config }
                }
            })
            $configFixups = @($psfConfigs | ForEach-Object { $_.Config.processes } | ForEach-Object { $_.fixups } |
                ForEach-Object { $_.dll } | Where-Object { $_ } | Select-Object -Unique)

            # ── Repoint each Application at its real executable ──────────
            foreach ($item in $wrapped) {
                $item.Node.SetAttribute('Executable', $item.Target)
                Write-MsixLog -Level Info -Message "Application '$($item.Id)': Executable restored to '$($item.Target)' (was '$($item.Launcher)')."

                # An extension of this app that names the same launcher (an
                # alias or protocol some tools point at PsfLauncher) follows the
                # app back to its real executable instead of dangling once the
                # launcher is deleted below.
                $launcherKey = _MsixNormalizePackagePath -Path $item.Launcher
                foreach ($node in @($item.Node.SelectNodes(".//*[local-name()='Extension' and @Executable]"))) {
                    if ((_MsixNormalizePackagePath -Path $node.GetAttribute('Executable')) -ne $launcherKey) { continue }
                    $node.SetAttribute('Executable', $item.Target)
                    Write-MsixLog -Level Info -Message "Application '$($item.Id)': $($node.Name) Category='$($node.GetAttribute('Category'))' re-pointed from the PSF launcher to '$($item.Target)'."
                }

                # Surface what the PSF config did for this app — all of it is lost.
                if ($item.Entry.PSObject.Properties['arguments'] -and $item.Entry.arguments) {
                    Write-MsixLog -Level Warning -Message "Application '$($item.Id)' had PSF launch arguments ('$($item.Entry.arguments)') — lost with PSF. Bake them into a wrapper or shortcut if still needed."
                }
                if ($item.Entry.PSObject.Properties['workingDirectory'] -and $item.Entry.workingDirectory) {
                    Write-MsixLog -Level Warning -Message "Application '$($item.Id)' had a PSF working-directory override ('$($item.Entry.workingDirectory)') — lost with PSF."
                }
                if ($item.Entry.PSObject.Properties['startScript'] -and $item.Entry.startScript) {
                    Write-MsixLog -Level Warning -Message "Application '$($item.Id)' had a PSF startScript — lost with PSF."
                }
                if ($item.Entry.PSObject.Properties['endScript'] -and $item.Entry.endScript) {
                    Write-MsixLog -Level Warning -Message "Application '$($item.Id)' had a PSF endScript — lost with PSF."
                }
            }
            if ($configFixups) {
                Write-MsixLog -Level Warning -Message ("PSF fixups removed with the framework: {0}. Behaviour they provided (file redirection, env vars, tracing, ...) is gone — validate the app still works." -f ($configFixups -join ', '))
            }
            if ($wrapped.Count -gt 0) { Save-MsixManifest -Manifest $manifest -Path $manifestPath }

            # ── Delete the PSF payload ────────────────────────────────────
            # Collected here, deleted below in ONE pass through the shared
            # removal helper: a declaration naming a deleted PSF file is
            # removed with it, so the repack cannot fail on the manifest.
            $toRemove = [System.Collections.Generic.List[object]]::new()
            foreach ($file in $psfBinaries) {
                $toRemove.Add([pscustomobject]@{ Rel = $file.FullName.Substring($workspace.Length + 1); Label = 'Removed PSF file' })
            }

            # Fixup DLLs: remove only fixups PSF actually ships or the config
            # declares. Matching '*Fixup*.dll' would also delete an application's
            # own 'ContosoFixup.dll'.
            $fixupNames = New-Object System.Collections.Generic.HashSet[string] ([StringComparer]::OrdinalIgnoreCase)
            foreach ($known in @($script:PsfFixupRegistry.Keys) + @($configFixups | ForEach-Object { _MsixGetPsfFixupBaseName -Dll $_ })) {
                [void]$fixupNames.Add("${known}.dll")
                [void]$fixupNames.Add("${known}32.dll")
                [void]$fixupNames.Add("${known}64.dll")
            }
            foreach ($file in @(Get-ChildItem -LiteralPath $workspace -Recurse -File -Filter '*.dll' -ErrorAction SilentlyContinue)) {
                if (-not $fixupNames.Contains($file.Name)) { continue }
                $rel = $file.FullName.Substring($workspace.Length + 1)
                if (@($toRemove | Where-Object { $_.Rel -eq $rel }).Count) { continue }
                $toRemove.Add([pscustomobject]@{ Rel = $rel; Label = 'Removed PSF fixup' })
            }
            foreach ($item in $psfConfigs) {
                $toRemove.Add([pscustomobject]@{ Rel = $item.Path.Substring($workspace.Length + 1); Label = 'Removed PSF file' })
            }
            $toRemove.Add([pscustomobject]@{ Rel = $script:PsfVfsFile; Label = 'Removed PSF file' })

            $strip = _MsixRemoveWorkspaceFile -Workspace $workspace -RelativePath @($toRemove | ForEach-Object { $_.Rel })
            $gone = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
            foreach ($rel in $strip.Removed) { [void]$gone.Add($rel) }
            $removedFiles = 0
            foreach ($item in $toRemove) {
                if (-not $gone.Contains($item.Rel)) { continue }
                $removedFiles++
                Write-MsixLog -Level Info -Message "$($item.Label): $($item.Rel)"
            }

            if ($wrapped.Count -eq 0 -and $removedFiles -eq 0) { return $null }
            @{ ExecutablesRestored = $wrapped.Count; FilesRemoved = $removedFiles }
        }
}

#endregion



# Backward-compatible plural aliases
Set-Alias New-MsixPsfArguments New-MsixPsfArgument
