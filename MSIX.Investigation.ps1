# =============================================================================
# MSIX Investigation Engine
# -----------------------------------------------------------------------------
# Automates the manual procedure documented at:
#   - psf/package-support-framework        (overall flow)
#   - psf/psf-current-working-directory    (Name Not Found under SysWOW64)
#   - psf/psf-filesystem-writepermission   (Access Denied / Generic Write
#                                           under Program Files\WindowsApps)
# =============================================================================

# Mapping from observed failure pattern -> recommended fixup name
$script:FailurePatternMap = @(
    @{
        Name      = 'WorkingDirectory'
        Pattern   = 'Name not found.*(System32|SysWOW64)'
        Fixup     = 'WorkingDirectory'
        Reason    = 'App reads files from CWD but CWD defaults to System32/SysWOW64.'
    },
    @{
        Name      = 'WriteToPackage'
        Pattern   = 'Access denied.*WindowsApps'
        Fixup     = 'FileRedirectionFixup'
        Reason    = 'App writes inside Program Files\WindowsApps (read-only).'
    },
    @{
        Name      = 'WriteToProgramFiles'
        Pattern   = 'Access denied.*Program Files'
        Fixup     = 'FileRedirectionFixup'
        Reason    = 'App writes to Program Files (denied for non-elevated).'
    },
    @{
        Name      = 'RegistryWrite'
        Pattern   = 'Access denied.*HKLM'
        Fixup     = 'RegLegacyFixups'
        Reason    = 'App requests write/full access to HKLM keys.'
    }
)

# Writing in the package's own folder (C:\Program Files\WindowsApps\<package>),
# measured on Windows build 26100 as a user without administrator rights:
#
#   no setting, or desktop6:FileSystemWriteVirtualization    access denied
#   uap10:InstalledLocationVirtualization (Windows 10 2004)  works, also for a DLL the app saves and loads
#   PSF FileRedirectionFixup                                 works, but a DLL saved there does not load
#
# The uap10 setting is only for that path. A write to C:\Program Files\<app> or
# C:\ProgramData\<app> still fails with it; PSF redirects those too.

# Where installers put an app, and what that folder is called under VFS in a
# package. Common Files first, as it is in Program Files.
$script:AppFolderRoots = [ordered]@{
    'C:\Program Files\Common Files\'       = 'ProgramFilesCommonX64'
    'C:\Program Files (x86)\Common Files\' = 'ProgramFilesCommonX86'
    'C:\Program Files\'                    = 'ProgramFilesX64'
    'C:\Program Files (x86)\'              = 'ProgramFilesX86'
    'C:\ProgramData\'                      = 'Common AppData'
}

function _MsixTestReadCall {
    # Whether a call does not write: from the function in a trace, or the operation and
    # the details of a Process Monitor row. That one shows read access as well for a
    # folder that the app makes, but "Disposition: Open" only for what exists.
    [OutputType([bool])]
    param([string]$Call)
    return $Call -match '^(AddDll|CreateProcess|Find|Get|Load|LZOpen|Query|Read|RemoveDll|SetCurrentDirectory|SetDll)' -or
        ($Call -match 'Disposition: Open\b' -and $Call -notmatch 'Desired Access: [^:]*(Write|Append|Delete|All Access)')
}

function _MsixGetOutsideWrite {
    <#
    The folder outside the package where an app cannot write, from one row of a
    trace or a Process Monitor capture. For C:\ProgramData\App\x.log:
      Folder  C:\ProgramData\App
      Base    VFS/Common AppData/App/, what PSF calls that folder
      Advice  what to do about it
    $false for a call there that is not a failed write of the app, and nothing for
    any other place. -Call is what _MsixTestReadCall takes.

    Not only "access denied" counts. The app sees a folder that is in the package,
    but it is not on the PC, so for Windows the path of a new file does not exist.
    An app that looks for a program that is not installed gets "path not found" as
    well. So that only counts in a folder of the app: a name in -AppName starts
    with the name of the folder. The same goes for FAILURE, when the log of PSF does
    not say why. With -AnyProgram, for a row that can be of another program, "access
    denied" only counts there too. -Skipped gets the other folders.
    #>
    [OutputType([pscustomobject], [bool])]
    param(
        [string]$Call,
        [string]$Path,
        [string]$Result,
        [string[]]$AppName,
        [switch]$AnyProgram,
        [System.Collections.Generic.HashSet[string]]$Skipped
    )

    $denied = $Result -match 'ACCESS[ _]?DENIED'
    if (-not $denied -and $Result -notmatch 'PATH[ _]NOT[ _]FOUND|^FAILURE$') { return }

    # As Windows reads the path: 'C:/ProgramData\\App' and 'C:\ProgramData\x\..\App'
    # are the same folder. .NET Framework refuses some paths, such as very long ones.
    $file = $Path.Replace('/', '\') -replace '^\\[\\?]\?\\'
    if ($file -match '^[A-Za-z]:\\') {
        try { $file = [IO.Path]::GetFullPath($file) } catch { $file = $file -replace '\\{2,}', '\' }
    }
    foreach ($root in $script:AppFolderRoots.Keys) {
        if (-not $file.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { continue }
        $app, $rest = $file.Substring($root.Length) -split '\\', 2
        # Not a folder of Windows, and not a file outside any folder. The path is
        # the folder itself when the app tries to make it.
        if ($app -in '', 'Common Files', 'Microsoft', 'WindowsApps' -or -not ($rest -or $Call -match 'CreateDirectory|Options: Directory')) { return }
        if (_MsixTestReadCall -Call $Call) { return $false }
        # As a whole word: the folder R is not of the app RStudio.
        $word = "^$([regex]::Escape($app))(?!\p{L})"
        if (($AnyProgram -or -not $denied) -and -not @($AppName | Where-Object { $_ -match $word }).Count) {
            if ($null -ne $Skipped) { $null = $Skipped.Add("$root$app") }
            return $false
        }
        $base = "VFS/$($script:AppFolderRoots[$root])/$app/"
        return [pscustomobject]@{
            Folder = "$root$app"
            Base   = $base
            Advice = "App cannot write in $root$app. No manifest setting allows that. Apply FileRedirectionFixup -Base '$(_MsixEscapeSingleQuote $base)' -Patterns '.*'."
        }
    }
}

function _MsixWriteSkippedFolder {
    # What _MsixGetOutsideWrite left out, so that no failed write is left out in silence.
    param([System.Collections.Generic.HashSet[string]]$Folder)
    if ($Folder.Count -gt 0) {
        Write-MsixLog -Level Info -Message "No finding for failed calls in these folders, as nothing shows that they belong to the app: $($Folder -join ', ')."
    }
}

function _MsixGetNamedBase {
    # The folder that a recommendation names as -Base '...', or nothing.
    [OutputType([string])]
    param([AllowNull()] [string]$Recommendation)
    if ($Recommendation -match "-Base '((?:[^']|'')*)'") { return $matches[1].Replace("''", "'") }
}

function _MsixGetOwnFolderWrite {
    # The folder of the package where the app writes according to this finding,
    # as -Base for New-MsixPsfFileRedirectionConfig: 'VFS/ProgramFilesX64/App/',
    # or '' for the package root. Nothing when the finding is not about that.
    [OutputType([string])]
    param([Parameter(Mandatory)] $Finding)

    if ($Finding.Category -eq 'ManifestFix:InstalledLocationVirtualization') {
        return _MsixGetNamedBase -Recommendation $Finding.Recommendation
    }
    if ($Finding.Category -eq 'FileRedirectionFixup' -and
        $Finding.Symptom -match "\\WindowsApps\\[^\\]+\\((?:.+\\)?)[^\\]+' returned (?:.*ACCESS[ _]?DENIED|FAILURE$)") {
        return $matches[1].Replace('\', '/')
    }
}


function _MsixTestInstalledLocationVirtualization {
    # Does the manifest already let the app write in its own folder?
    [OutputType([bool])]
    param([Parameter(Mandatory)] [xml]$Manifest)

    return [bool]$Manifest.SelectSingleNode("/*/*[local-name()='Extensions']/*[@Category='windows.installedLocationVirtualization']")
}


function Add-MsixDiagnosticTrace {
    <#
    .SYNOPSIS
        Injects TraceFixup into a package with allFailures levels for diagnostics.
        Output is sent to the attached debugger / DebugView.

    .DESCRIPTION
        Equivalent to manually adding the TraceFixup snippet from the PSF docs.
        The package is repacked and re-signed; install it, start DebugView
        (https://learn.microsoft.com/sysinternals/downloads/debugview) and then the
        app. File > Save As in DebugView makes the log for
        Get-MsixCompatibilityReport -TraceLogPath. See docs/fixup-Trace.md.

    .PARAMETER PackagePath
        Path to the .msix to instrument.

    .PARAMETER OutputPath
        Write the modified package here instead of overwriting -PackagePath.

    .PARAMETER SkipSigning
        Do not sign the resulting package.

    .PARAMETER Pfx
        Signing certificate file. Omit to sign with the publisher's certificate
        from the certificate store.

    .PARAMETER PfxPassword
        SecureString password of the -Pfx file.
        .EXAMPLE
        # Inject the PSF TraceFixup so DebugView shows API-level traces
        Add-MsixDiagnosticTrace -PackagePath app.msix -SkipSigning

    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [string]$OutputPath,
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    if (-not $PSCmdlet.ShouldProcess($PackagePath, 'Add Diagnostic Trace')) { return }

    $trace = New-MsixPsfTraceConfig -FilesystemLevel 'allFailures' -RegistryLevel 'allFailures'
    Add-MsixPsfV2 -PackagePath $PackagePath -Fixups @($trace) `
                  -OutputPath $OutputPath -SkipSigning:$SkipSigning `
                  -Pfx $Pfx -PfxPassword $PfxPassword
}


function Resolve-MsixProcMonPath {
    <#
    .SYNOPSIS
        Finds procmon.exe (Sysinternals Process Monitor). Order:
        $env:MSIX_PROCMON_PATH > PATH > the module's tools folder, where
        Install-MsixProcMon puts it > C:\PSF\ProcessMonitor > Sysinternals
        install dirs. Returns nothing when there is none.
        .EXAMPLE
        # Where is procmon.exe?
        Resolve-MsixProcMonPath

    #>
    [CmdletBinding()]
    param()

    # SECURITY (#147): Process Monitor needs a kernel driver, so it is run
    # ELEVATED. Every candidate below is therefore verified before it is handed
    # back to a caller that will execute it. 'C:\PSF\...' is the sharp edge: the
    # root of C: grants Authenticated Users CreateDirectories, and C:\PSF does
    # not exist by default - so any standard user could create it, own the
    # contents, and have their binary run as SYSTEM. The same applies to the
    # MSIX_PROCMON_PATH override, which is a plain user-settable variable.
    $toolsRoot = $null
    try { $toolsRoot = Get-MsixToolsRoot } catch { Write-MsixLog -Level Debug -Message "No tools folder to look for Process Monitor in: $($_.Exception.Message)" }
    foreach ($p in @(
        $(if ($env:MSIX_PROCMON_PATH -and (Test-Path -LiteralPath $env:MSIX_PROCMON_PATH)) { (Resolve-Path -LiteralPath $env:MSIX_PROCMON_PATH).Path }),
        $((Get-Command -Name procmon.exe, procmon64.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source),
        $(if ($toolsRoot) { Join-Path -Path $toolsRoot -ChildPath 'procmon\Procmon.exe' }),
        $(if ($toolsRoot) { Join-Path -Path $toolsRoot -ChildPath 'procmon\Procmon64.exe' }),
        'C:\PSF\ProcessMonitor\Procmon.exe',
        'C:\PSF\ProcessMonitor\Procmon64.exe',
        "${env:ProgramFiles}\SysInternals\Procmon.exe",
        "${env:ProgramFiles}\SysInternalsSuite\Procmon.exe"
    )) {
        if (-not $p) { continue }
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        if (_MsixTestTrustedExecutable -Path $p -ToolName 'Process Monitor') { return $p }
    }
    return $null
}


function Invoke-MsixProcMonCapture {
    <#
    .SYNOPSIS
        Launches a packaged app under Process Monitor, captures filtered failure
        events into a PML file, and returns the PML path.

    .PARAMETER PackageFamilyName
        e.g. 'Contoso.App_8wekyb3d8bbwe' (from Get-AppxPackage).

    .PARAMETER AppId
        Application Id from the manifest.

    .PARAMETER OutputPml
        Path for the captured PML log (default: temp).

    .PARAMETER DurationSeconds
        How long to capture before terminating procmon.

    .PARAMETER ProcessName
        Optional process name to filter for (improves signal-to-noise).

    .NOTES
        Requires Sysinternals Process Monitor: Install-MsixProcMon downloads it.
        See https://learn.microsoft.com/sysinternals/downloads/procmon
        .EXAMPLE
        # Start the installed app and record its failures for a minute
        $pml = Invoke-MsixProcMonCapture -PackageFamilyName 'Contoso.App_8wekyb3d8bbwe' `
            -AppId 'App' -DurationSeconds 60

    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [string]$PackageFamilyName,
        [Parameter(Mandatory)]
        [string]$AppId,
        [string]$OutputPml = (Join-Path -Path $env:TEMP -ChildPath "msix-procmon-$([guid]::NewGuid().ToString('N').Substring(0,8)).pml"),
        [int]$DurationSeconds = 30,
        [string]$ProcessName
    )
    $procmon = Resolve-MsixProcMonPath
    if (-not $procmon) {
        throw 'Process Monitor (procmon.exe) not found. Run Install-MsixProcMon, set $env:MSIX_PROCMON_PATH or place it on PATH.'
    }

    Write-MsixLog -Level Info -Message "Starting Process Monitor capture: $OutputPml"

    # Pre-configure filter rules in registry before launch (best-effort)
    if ($ProcessName) {
        $filtered = Set-MsixProcMonFilterRule -ProcessNames @($ProcessName)
        if ($filtered) {
            Write-MsixLog -Level Info -Message "Procmon filter set: Process Name is '$ProcessName'"
        } else {
            Write-MsixLog -Level Warning -Message "Could not pre-set Procmon filter; set manually: Process Name is '$ProcessName'"
        }
    }

    # Procmon CLI: /AcceptEula /Quiet /Minimized /BackingFile <pml> /Runtime <sec>
    $procmonArgs = @('/AcceptEula', '/Quiet', '/Minimized', '/BackingFile', "`"$OutputPml`"")
    Start-Process -FilePath $procmon -ArgumentList $procmonArgs -WindowStyle Minimized

    try {
        # Wait until it records: an app that fails at its start can be gone
        # within a second. The limit keeps an unattended run from hanging when
        # Process Monitor does not start.
        Start-Process -FilePath $procmon -ArgumentList @('/AcceptEula', '/WaitForIdle') -PassThru |
            Wait-Process -Timeout 60 -ErrorAction SilentlyContinue

        # The app itself, as the Start menu starts it. This used to run cmd.exe
        # with Invoke-CommandInDesktopPackage, so the capture never saw the app.
        $aumid = "$PackageFamilyName!$AppId"
        Write-MsixLog -Level Info -Message "Launching $aumid"
        try {
            Start-Process -FilePath "shell:AppsFolder\$aumid" -ErrorAction Stop
        } catch {
            throw "Cannot start '$aumid'. Check that the package is installed for this user. $($_.Exception.Message)"
        }
        Start-Sleep -Seconds $DurationSeconds
    } finally {
        Write-MsixLog -Level Info -Message "Stopping Process Monitor capture"
        Start-Process -FilePath $procmon -ArgumentList @('/Terminate') -Wait
    }

    if (-not (Test-Path -LiteralPath $OutputPml)) {
        throw "Procmon capture failed; PML not created: $OutputPml"
    }
    return $OutputPml
}


function Get-MsixProcMonFailure {
    <#
    .SYNOPSIS
        Converts a Procmon PML log to CSV via procmon.exe and returns failure
        rows (Result != SUCCESS) parsed into objects.

    .PARAMETER PmlPath
        Path to the .pml file produced by Invoke-MsixProcMonCapture.

    .PARAMETER ProcessName
        Only the rows of these processes. A part of the name is enough.
        .EXAMPLE
        # Pull the failure rows out of a ProcMon capture
        Get-MsixProcMonFailure -PmlPath .\trace.pml -ProcessName app

    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PmlPath,
        [string[]]$ProcessName
    )

    if (-not (Test-Path -LiteralPath $PmlPath)) { throw "PML not found: $PmlPath" }

    $procmon = Resolve-MsixProcMonPath
    if (-not $procmon) { throw 'procmon.exe not found.' }

    $csv = [System.IO.Path]::ChangeExtension($PmlPath, '.csv')
    Write-MsixLog -Level Info -Message "Converting PML -> CSV: $csv"

    # Process Monitor ends by itself after the export. With /Terminate on this
    # command line it ends before the export, and there never was a CSV.
    $null = Invoke-MsixProcess -FilePath $procmon -ArgumentList @('/AcceptEula', '/OpenLog', $PmlPath, '/SaveAs', $csv, '/SaveApplyFilter', '/Quiet')
    if (-not (Test-Path -LiteralPath $csv)) {
        throw "Procmon failed to export CSV from $PmlPath"
    }

    $rows = Import-Csv -Path $csv
    if ($ProcessName) {
        # A capture has many rows of few processes: decide once per process.
        $keep = @{}
        $rows = foreach ($row in $rows) {
            $process = [string]$row.'Process Name'
            if (-not $keep.ContainsKey($process)) {
                $keep[$process] = @($ProcessName | Where-Object { $process -like "*$_*" }).Count -gt 0
            }
            if ($keep[$process]) { $row }
        }
    }

    return $rows | Where-Object { $_.Result -and $_.Result -ne 'SUCCESS' }
}


function Get-MsixStaticAnalysis {
    <#
    .SYNOPSIS
        Inspects an MSIX package without running it and returns a list of
        likely PSF-fixable issues.

    .DESCRIPTION
        Static heuristics:
          - Working-directory mismatch (executable in subfolder, no PSF wrap)
          - Hardcoded log/config files in same dir as exe (write-permission risk)
          - .ini files inside VFS\ProgramFilesX64 (write-permission risk)
          - Missing PSF when the manifest has multiple Applications with shared dir
          - Sniff for known problematic launchers (registered, but no fixups)
          - Detect existing PSF integration so re-runs are idempotent

    .PARAMETER PackagePath
        The .msix file to analyse (read-only; not modified).
        .EXAMPLE
        # Static PSF-fixable issue scan (no app launch needed)
        Get-MsixStaticAnalysis -PackagePath app.msix

    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,

        # Emit results as a SARIF 2.1.0 document instead of pscustomobject[].
        # Pipe into Out-File / ConvertTo-Json to land a .sarif file that
        # GitHub Code Scanning / Azure DevOps / Defender for DevOps can ingest.
        [switch]$Sarif
    )

    $toolsRoot = Get-MsixToolsRoot
    $fileinfo  = Get-Item -LiteralPath $PackagePath
    $workspace = New-MsixWorkspace -PackageName "$($fileinfo.BaseName)-static"
    $findings  = @()

    try {
        $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('unpack', '/p', $fileinfo.FullName, '/d', $workspace, '/o')
        Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx unpack'

        $null = Test-MsixManifest -Path "$workspace\AppxManifest.xml"
        [xml]$manifest = Get-MsixManifest -Path "$workspace\AppxManifest.xml"
        $apps = @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ })

        # A package that already has the fix does not get the writable-file
        # finding again (issue #28). desktop6:FileSystemWriteVirtualization does
        # not count: with it the app still can't write in its own folder.
        $hasIlv = _MsixTestInstalledLocationVirtualization -Manifest $manifest

        # Detect existing PSF.
        # Use GetAttribute() rather than the PowerShell XML shorthand to avoid member-enumeration
        # edge cases when the manifest has a single Application element (shorthand returns a scalar;
        # -match on a scalar yields $true/$false whose .Count is always 1, creating false positives).
        # Also require config.json to be present — PsfLauncher without config.json is not valid PSF.
        $psfApps = @($apps | Where-Object { _MsixTestPsfLauncherPath -Path $_.GetAttribute('Executable') })
        $hasPsf  = $psfApps.Count -gt 0
        if ($hasPsf) {
            $cfgJson = @(Get-ChildItem -LiteralPath $workspace -Recurse -Filter 'config.json' -ErrorAction SilentlyContinue)
            $hasPsf  = $cfgJson.Count -gt 0   # bare PsfLauncher with no config.json is not real PSF
        }
        if ($hasPsf) {
            $findings += [pscustomobject]@{
                Severity     = 'Info'
                Category     = 'PSF'
                Symptom      = 'Package already wraps applications with PsfLauncher.'
                Recommendation = 'Inspect existing config.json before adding more fixups.'
                AppId        = ($psfApps | ForEach-Object { $_.GetAttribute('Id') }) -join ','
            }
            $redirected = @($psfApps | Where-Object {
                $psf = _MsixFindPsfConfig -Workspace $workspace -LauncherPath $_.GetAttribute('Executable') -AppId $_.GetAttribute('Id')
                @($psf.Config.processes.fixups.dll) -match $script:IsolationPsfRedirection
            })
            if ($redirected) {
                $findings += [pscustomobject]@{
                    Severity       = 'Warning'
                    Category       = 'IsolationLosesFileRedirection'
                    Symptom        = 'The package uses the file redirection of PSF, which does not load in an isolated app.'
                    Recommendation = "Only for app isolation: use Set-MsixInstalledLocationVirtualization for files in the app's own folder. The other PSF fixups keep working."
                    AppId          = ($redirected | ForEach-Object { $_.GetAttribute('Id') }) -join ','
                    Evidence       = 'FileRedirectionFixup'
                }
            }
        }

        # A COM server on package level is not in the way.
        $comApps = @($apps | Where-Object { @(_MsixGetAppContainerObstacle -Application $_) -contains 'windows.comServer' })
        if ($comApps) {
            $findings += [pscustomobject]@{
                Severity       = 'Warning'
                Category       = 'IsolationBlockedByComServer'
                Symptom        = 'The app has a COM server, which Windows does not allow in a plain AppContainer.'
                Recommendation = 'Only for app isolation: Add-MsixAppIsolation -Mode AppSilo keeps the COM server. -RemoveComServer takes it out, together with the Explorer menu that needs it.'
                AppId          = ($comApps | ForEach-Object { $_.GetAttribute('Id') }) -join ','
                Evidence       = 'windows.comServer'
            }
        }

        foreach ($app in $apps) {
            $exe = $app.Executable
            if (-not $exe) { continue }

            # Working directory heuristic: exe lives in a subfolder
            if ($exe.Contains('\') -and -not $hasPsf) {
                $relDir = $exe.Substring(0, $exe.LastIndexOf('\'))
                $exeFs  = Join-Path -Path $workspace -ChildPath $exe
                if (Test-Path -LiteralPath $exeFs) {
                    $companions = Get-ChildItem -LiteralPath (Split-Path -Path $exeFs) -File -ErrorAction SilentlyContinue |
                                  Where-Object { $_.Extension -in '.ini', '.cfg', '.config', '.txt', '.dat', '.dll' }
                    if ($companions) {
                        $findings += [pscustomobject]@{
                            Severity        = 'Warning'
                            Category        = 'WorkingDirectory'
                            Symptom         = "Executable depends on companion files in $relDir but no workingDirectory set."
                            Recommendation  = "Add PSF with workingDirectory='$($relDir.Replace('\','/'))/'."
                            AppId           = $app.Id
                            Evidence        = ($companions | Select-Object -First 5 -ExpandProperty Name) -join ', '
                        }
                    }
                }
            }

            # Write-permission heuristic: log/cache/data files shipped under VFS.
            if (-not $hasIlv) {
                # Apps whose Executable attribute is just a leaf filename
                # (no '\' separator — e.g. "notepad++.exe" at the package
                # root) have no "exe directory" to anchor the scan, so we
                # walk the whole workspace and emit a recommendation with
                # an empty -Base. Without this guard $exe.LastIndexOf('\')
                # returns -1 and Substring(0, -1) throws "length must be a
                # non-negative value" mid-investigation, killing the whole
                # report.
                $hasDir = $exe.Contains('\')
                $appDir = if ($hasDir) { Join-Path -Path $workspace -ChildPath ($exe.Substring(0, $exe.LastIndexOf('\'))) } else { $workspace }
                if (Test-Path -LiteralPath $appDir) {
                    $writableHints = Get-ChildItem -LiteralPath $appDir -Recurse -File -ErrorAction SilentlyContinue |
                                     Where-Object { $_.Extension -in '.log', '.tmp', '.cache' -or
                                                    $_.Name -match '^(settings|user|state)\.' }
                    if ($writableHints) {
                        $base = if ($hasDir) { ($exe.Substring(0, $exe.LastIndexOf('\'))).Replace('\','/') + '/' } else { '' }
                        $recPsf = "Apply FileRedirectionFixup -Base '$(_MsixEscapeSingleQuote $base)' -Patterns '.*'"
                        $findings += [pscustomobject]@{
                            Severity        = 'Warning'
                            Category        = 'ManifestFix:InstalledLocationVirtualization'
                            Symptom         = 'Writable-looking files shipped inside the VFS payload.'
                            Recommendation  = "Preferred (Windows 10 2004 and later): Set-MsixInstalledLocationVirtualization -PackagePath '$PackagePath'  | Alternative for older builds: $recPsf"
                            AppId           = $app.Id
                            Evidence        = ($writableHints | Select-Object -First 5 -ExpandProperty Name) -join ', '
                        }
                    }
                }
            }
        }

        # Multi-app shared folder
        if ($apps.Count -gt 1 -and -not $hasPsf) {
            $findings += [pscustomobject]@{
                Severity        = 'Info'
                Category        = 'MultiApp'
                Symptom         = "Package contains $($apps.Count) Applications."
                Recommendation  = 'PSF will create one PsfLauncher per app; ensure all of them are listed in config.json applications[].'
                AppId           = ($apps.Id -join ',')
            }
        }

        # Quick filename scan for auto-updater binaries — uses the already-
        # unpacked $workspace so we don't pay the unpack cost twice.
        # Get-MsixUpdaterCandidate runs separately via the heuristic merge
        # below; this static-analysis hit surfaces the same evidence earlier
        # in the report's flow.
        try {
            $updaterPatterns = @(
                '^.*updater?\.exe$', '^.*updatesvc.*\.exe$',
                '^.*sparkle.*\.(dll|exe)$', '^.*squirrel.*\.exe$',
                '^GoogleUpdate.*\.exe$', '^MicrosoftEdgeUpdate.*\.exe$',
                '^omaha.*\.exe$', '^.*autoupdater?.*\.exe$',
                '^.*maintenanceservice.*\.exe$', '^.*winsparkle.*\.(dll|exe)$'
            )
            $updaterExclude = @('^psf', '^msvc', '^vcruntime', '^api-ms-win-', '^msix')
            Get-ChildItem -LiteralPath $workspace -Recurse -File -ErrorAction SilentlyContinue |
                ForEach-Object {
                    $leaf = $_.Name
                    foreach ($ex in $updaterExclude) { if ($leaf -match $ex) { return } }
                    foreach ($p in $updaterPatterns) {
                        if ($leaf -match $p) {
                            $relPath = $_.FullName.Substring($workspace.Length + 1)
                            $findings += [pscustomobject]@{
                                Severity        = 'Info'
                                Category        = 'UpdaterArtifact'
                                Symptom         = "Auto-updater shipped in package: $relPath"
                                Recommendation  = "Remove-MsixUpdaterArtifact -PackagePath '$PackagePath'"
                                AppId           = $null
                                Evidence        = $relPath
                            }
                            break
                        }
                    }
                }
        } catch { Write-MsixLog -Level Debug -Message "Static updater scan skipped: $_" }

        # Merge in heuristic heuristic findings (uninstaller artefacts,
        # Run keys, alias suggestions, missing VC runtimes). Defined in
        # MSIX.Heuristics.ps1 — same module scope, so just call it.
        if (Get-Command Get-MsixHeuristicFinding -ErrorAction SilentlyContinue) {
            try {
                $heuristicFindings = Get-MsixHeuristicFinding -PackagePath $PackagePath
                if ($heuristicFindings) { $findings += @($heuristicFindings) }
            } catch {
                Write-MsixLog -Level Debug -Message "Heuristics raised: $_"
            }
        }

        if ($Sarif) {
            return ConvertTo-MsixSarif -Findings $findings -PackagePath $PackagePath -Tool 'Get-MsixStaticAnalysis'
        }
        return $findings

    } finally {
        _MsixRemoveScratch -Path $workspace
    }
}


function Get-MsixCompatibilityReport {
    <#
    .SYNOPSIS
        Combines static analysis with optional procmon failures and produces a
        single report object with recommended fixup hashtables ready to feed
        into Add-MsixPsfV2 / Invoke-MsixPipeline.

    .DESCRIPTION
        With a trace or a procmon log, the report also shows where the app was
        denied to write, and what helps:
          its own folder          Set-MsixInstalledLocationVirtualization
          C:\Program Files\<app>  PSF FileRedirection with that folder as base; no
          C:\ProgramData\<app>    manifest setting allows it
          HKLM                    PSF RegLegacyFixups

        "Path not found" counts too for those two folders: that is the answer when
        the folder is only in the package. An app that looks for another program
        gets it as well, so the folder must have the name of the app, of its
        publisher, or of a folder in the package. The log names the others.
        Without -ProcessName, that also holds for "access denied" to a program that
        is not in the package: a procmon log has every program on the PC.

    .PARAMETER PackagePath
        The .msix file.

    .PARAMETER PmlPath
        Optional procmon log captured with Invoke-MsixProcMonCapture.

    .PARAMETER TraceLogPath
        Optional log of PSF's TraceFixup, saved by DebugView. Add-MsixDiagnosticTrace
        puts TraceFixup in the package, and docs/fixup-Trace.md has the other steps.

    .PARAMETER ProcessName
        Optional procmon process-name filter.

    .OUTPUTS
        [pscustomobject] with Findings (array), SuggestedFixups (hashtable[], for
        Add-MsixPsfV2) and SuggestedManifestFixes (the cmdlets that solve a
        finding with a manifest setting instead).
        .EXAMPLE
        # Full compatibility report for a package
        $report = Get-MsixCompatibilityReport -PackagePath app.msix
        ConvertTo-MsixReportHtml -Report $report -PackagePath app.msix | Set-Content report.html

    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [string]$PmlPath,
        [string]$TraceLogPath,
        [string]$ProcessName
    )

    Write-MsixLog -Level Info -Message "Static analysis: $PackagePath"
    $static = Get-MsixStaticAnalysis -PackagePath $PackagePath

    # What shows that a folder on the PC belongs to the app: its name, that of its
    # publisher, and those of the folders in the package. That does not have to be
    # the same folder: installers often make C:\ProgramData\App without files, and a
    # package cannot hold an empty folder. The name can have a version behind it.
    $names = $programs = @()
    if ($TraceLogPath -or $PmlPath) {
        $files      = @(_MsixGetPackagePayloadPath -PackagePath $PackagePath)
        $programs   = @($files -match '\.exe$' | ForEach-Object { $_.Split('\')[-1] })
        $properties = (Get-MsixManifest -Path $PackagePath).Package.Properties
        $names      = @($properties.DisplayName, $properties.PublisherDisplayName) +
                      @($files | ForEach-Object { if ($_ -match '^VFS\\[^\\]+\\([^\\]+)\\') { $matches[1] } } | Sort-Object -Unique)
    }

    # ── Dynamic: trace fixup output (DebugView log) ──
    $traceFindings = @()
    if ($TraceLogPath) {
        Write-MsixLog -Level Info -Message "Trace analysis: $TraceLogPath"
        $traceFindings = @(Get-MsixTraceFailure -Path $TraceLogPath | ConvertFrom-MsixTraceToFinding -AppName $names)
    }

    $dynamic = @()
    if ($PmlPath) {
        Write-MsixLog -Level Info -Message "Dynamic analysis: $PmlPath"
        $failures = Get-MsixProcMonFailure -PmlPath $PmlPath -ProcessName $ProcessName
        $skipped  = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
        foreach ($f in $failures) {
            $write = _MsixGetOutsideWrite -Call "$($f.Operation) $($f.Detail)" -Path $f.Path -Result $f.Result -AppName $names `
                -AnyProgram:(-not $ProcessName -and $f.'Process Name' -notin $programs) -Skipped $skipped
            if ($false -eq $write) { continue }
            $maps  = if ($write) { @{ Pattern = '.'; Fixup = 'FileRedirectionFixup'; Reason = $write.Advice } } else { $script:FailurePatternMap }
            foreach ($map in $maps) {
                $combined = "$($f.Result) $($f.Path) $($f.Detail)"
                if ($combined -match $map.Pattern) {
                    $dynamic += [pscustomobject]@{
                        Severity       = 'Error'
                        Category       = $map.Fixup
                        Symptom        = "$($f.Operation) on '$($f.Path)' returned $($f.Result)"
                        Recommendation = $map.Reason
                        AppId          = $null
                        Evidence       = "$($f.'Process Name'): $($f.Operation)"
                    }
                    break
                }
            }
        }
        _MsixWriteSkippedFolder -Folder $skipped
    }

    $allFindings = @($static) + @($dynamic) + @($traceFindings)

    # Writes in the package's own folder: one manifest setting allows them. A
    # package that has it needs nothing more, no PSF either: a trace that still
    # shows a denied write there is from before the setting (issue #28).
    $ownFolder = @($allFindings | Where-Object { $null -ne (_MsixGetOwnFolderWrite -Finding $_) }).Count -gt 0
    $hasIlv    = $ownFolder -and (_MsixTestInstalledLocationVirtualization -Manifest (Get-MsixManifest -Path $PackagePath))

    # Synthesise concrete fixup hashtables for the ones we have enough info for
    $suggested = @()
    foreach ($f in $allFindings) {
        switch ($f.Category) {
            'WorkingDirectory' {
                # We don't add a fixup; this is handled via -WorkingDirectory in Add-MsixPsfV2
            }
            'FileRedirectionFixup' {
                # PSF needs the folder: where the write was denied, or what the
                # recommendation names. All files in it, as the app may write more
                # than the trace shows.
                $base = _MsixGetOwnFolderWrite -Finding $f
                if ($null -eq $base) { $base = _MsixGetNamedBase -Recommendation $f.Recommendation }
                elseif ($hasIlv)     { $base = $null }
                if ($null -ne $base) { $suggested += New-MsixPsfFileRedirectionConfig -Base $base -Patterns '.*' }
            }
            'RegLegacyFixups' {
                $suggested += New-MsixPsfRegLegacyConfig -Hive HKLM -Access Full2MaxAllowed -Patterns 'SOFTWARE\*'
            }
        }
    }

    # There is no manifest setting for HKLM: desktop6:RegistryWriteVirtualization
    # only changes where HKCU writes go.
    $manifestAlternatives = @()
    if ($ownFolder -and -not $hasIlv) {
        $manifestAlternatives += [pscustomobject]@{
            Cmdlet = 'Set-MsixInstalledLocationVirtualization'
            Reason = 'Lets the app write in its own folder without PSF (Windows 10 2004 and later)'
        }
    }

    # Not 'Select-Object -Unique': to that, any two hashtables are equal, so only
    # the first suggestion was left.
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $suggested = @($suggested | Where-Object { $seen.Add((_MsixGetNodeText -Value (_MsixConvertToNode -Value $_))) })

    $report = [pscustomobject]@{
        PackagePath            = $PackagePath
        Findings               = $allFindings
        SuggestedFixups        = $suggested
        SuggestedManifestFixes = $manifestAlternatives
        ProcMonLog             = $PmlPath
        RecommendedCommands    = $null
    }

    # Generate copy-paste-ready PowerShell for the operator. Defined in
    # MSIX.Debug.ps1 and is dot-sourced into the same module scope.
    if (Get-Command Get-MsixDebugRecommendation -ErrorAction SilentlyContinue) {
        $report.RecommendedCommands = Get-MsixDebugRecommendation -Report $report -PackagePath $PackagePath
    }

    return $report
}


function Invoke-MsixInvestigation {
    <#
    .SYNOPSIS
        End-to-end investigation orchestrator. Runs static analysis (always) and,
        if the package is installed, optionally drives procmon + parses results.

    .PARAMETER PackagePath
        The .msix file to investigate.

    .PARAMETER WithProcMon
        Also capture a runtime trace under Process Monitor. Requires the package
        to be installed and procmon.exe available.

    .PARAMETER PackageFamilyName
        Required when -WithProcMon is set.

    .PARAMETER AppId
        Required when -WithProcMon is set.
    .PARAMETER DurationSeconds
        How long to capture for. Default 30s.

    .EXAMPLE
        Invoke-MsixInvestigation -PackagePath app.msix

    .EXAMPLE
        Invoke-MsixInvestigation -PackagePath app.msix -WithProcMon `
            -PackageFamilyName 'Contoso.App_8wekyb3d8bbwe' -AppId 'App'
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [switch]$WithProcMon,
        [string]$PackageFamilyName,
        [string]$AppId,
        [int]$DurationSeconds = 30,
        [string]$ProcessName,
        # Path to a saved DebugView log (or any text file containing
        # PSF TraceFixup OutputDebugString lines).
        [string]$TraceLogPath
    )

    $pml = $null
    if ($WithProcMon) {
        if (-not $PackageFamilyName -or -not $AppId) {
            throw '-WithProcMon requires -PackageFamilyName and -AppId.'
        }
        $pml = Invoke-MsixProcMonCapture -PackageFamilyName $PackageFamilyName `
                                         -AppId $AppId `
                                         -DurationSeconds $DurationSeconds `
                                         -ProcessName $ProcessName
    }

    return Get-MsixCompatibilityReport -PackagePath $PackagePath `
                                       -PmlPath $pml `
                                       -TraceLogPath $TraceLogPath `
                                       -ProcessName $ProcessName
}


# Backward-compatible plural aliases
Set-Alias Get-MsixProcMonFailures Get-MsixProcMonFailure
