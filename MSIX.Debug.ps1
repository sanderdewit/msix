# =============================================================================
# Debug & Sandbox helpers
# -----------------------------------------------------------------------------
# Goal: an admin downloads / receives a possibly-broken .msix, drops it in a
# folder, and runs ONE command. The module then:
#
#   1. Runs static analysis on the package
#   2. Spits out a numbered list of exact PowerShell commands to fix it
#   3. Optionally launches Process Monitor + DebugView, ready to capture
#   4. Optionally spins up a Windows Sandbox configured to load this module,
#      install the package, and start the debug session inside it
# =============================================================================

function Resolve-MsixDebugViewPath {
    <#
    .SYNOPSIS
        Locates Dbgview64.exe / Dbgview.exe (Sysinternals DebugView).

    .DESCRIPTION
        Resolution order:
          1. $env:MSIX_DEBUGVIEW_PATH (set by Install-MsixDebugView).
          2. The current PATH (Get-Command Dbgview*.exe).
          3. The module's tools root: "(Get-MsixToolsRoot)\debugview\Dbgview64.exe"
             (and the 32-bit variant), plus a legacy fallback under
             "(Get-MsixToolsRoot)\procmon\".
          4. Common Sysinternals install folders under Program Files.

        Returns $null when nothing is found, so callers can decide whether to
        invoke Install-MsixDebugView.

    .OUTPUTS
        [string] full path to Dbgview*.exe, or $null.

    .EXAMPLE
        # Find DebugView so a one-off TraceFixup viewer can be launched.
        $exe = Resolve-MsixDebugViewPath
        if ($exe) { Start-Process -FilePath $exe }
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param()
    # SECURITY (#147): DebugView is launched by the debug session, often
    # elevated, and MSIX_DEBUGVIEW_PATH is a plain user-settable variable. Verify
    # every candidate before returning one to a caller that will execute it, and
    # skip (rather than fail) an untrusted candidate so a poisoned override
    # cannot deny service either.
    $toolsRoot = Get-MsixToolsRoot
    foreach ($p in @(
        $(if ($env:MSIX_DEBUGVIEW_PATH -and (Test-Path -LiteralPath $env:MSIX_DEBUGVIEW_PATH)) { (Resolve-Path -LiteralPath $env:MSIX_DEBUGVIEW_PATH).Path }),
        $((Get-Command -Name Dbgview.exe, Dbgview64.exe -ErrorAction SilentlyContinue | Select-Object -First 1).Source),
        (Join-Path -Path $toolsRoot -ChildPath 'debugview\Dbgview64.exe'),
        (Join-Path -Path $toolsRoot -ChildPath 'debugview\Dbgview.exe'),
        (Join-Path -Path $toolsRoot -ChildPath 'procmon\Dbgview64.exe'),
        (Join-Path -Path $toolsRoot -ChildPath 'procmon\Dbgview.exe'),
        "${env:ProgramFiles}\SysInternals\Dbgview64.exe",
        "${env:ProgramFiles}\SysInternals\Dbgview.exe",
        "${env:ProgramFiles}\SysInternalsSuite\Dbgview64.exe",
        "${env:ProgramFiles}\SysInternalsSuite\Dbgview.exe"
    )) {
        if (-not $p) { continue }
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { continue }
        if (_MsixTestTrustedExecutable -Path $p -ToolName 'DebugView') { return $p }
    }
    return $null
}


function Get-MsixDebugRecommendation {
    <#
    .SYNOPSIS
        Converts a compatibility report's findings into a numbered list of
        copy-paste-ready PowerShell commands.

    .DESCRIPTION
        Each command is annotated with:
          - what symptom it addresses
          - which AppId it applies to (if known)
          - why this fix is recommended

    .PARAMETER Report
        Output of Get-MsixCompatibilityReport / Invoke-MsixInvestigation.

    .PARAMETER PackagePath
        Used in the generated commands. Defaults to $Report.PackagePath.

    .PARAMETER Pfx
        Path to a PFX file. Interpolated into signing parts of the recommended
        commands. When omitted, a placeholder is emitted.

    .PARAMETER PfxPassword
        SecureString password for the PFX. NEVER interpolated into the output —
        instead the recommendation tells the operator to pass the same
        SecureString (or prompts via Read-Host -AsSecureString). The actual
        password value MUST NOT reach disk via this function.

    .OUTPUTS
        [string[]] — one entry per recommendation, formatted for printing
                    or piping into a .ps1 file. The actual SecureString value
                    of -PfxPassword is NEVER expanded into the output: the
                    generated script always references a
                    (Read-Host -AsSecureString) prompt so secrets stay off
                    disk.

    .EXAMPLE
        # Inspect the recommended remediation script for a problematic package.
        $report = Invoke-MsixInvestigation -PackagePath C:\drop\app.msix
        Get-MsixDebugRecommendation -Report $report -Pfx C:\certs\debug.pfx

    .EXAMPLE
        # Pass a SecureString to satisfy the signature, while the output still
        # emits a Read-Host prompt placeholder (the password never reaches disk).
        $pw = Read-Host -AsSecureString -Prompt 'PFX password'
        Get-MsixDebugRecommendation -Report $report -Pfx C:\certs\debug.pfx -PfxPassword $pw |
            Set-Content recommended.ps1
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)]
        $Report,
        [string]$PackagePath,
        [string]$Pfx          = '<path-to-cert.pfx>',
        [SecureString]$PfxPassword
    )

    if (-not $PackagePath) { $PackagePath = $Report.PackagePath }

    # Render the -PfxPassword argument as a SecureString-prompting placeholder.
    # We deliberately never expand the SecureString to plain text — the actual
    # password value must NEVER appear in the generated script.
    $passwordPlaceholder = '(Read-Host -AsSecureString -Prompt ''Enter PFX password'')'
    $passArg = if ($PfxPassword) {
        # Caller supplied the SecureString; recommendation just references the
        # placeholder. Operator re-supplies the same SecureString manually.
        "-PfxPassword $passwordPlaceholder"
    } else {
        "-PfxPassword $passwordPlaceholder"
    }

    $lines = [System.Collections.Generic.List[string]]::new()
    $i = 0

    foreach ($f in @($Report.Findings)) {
        $i++
        $header = "# [$i] [$($f.Severity)] $($f.Category) — $($f.Symptom)"
        if ($f.AppId)    { $header += "  (App: $($f.AppId))" }
        if ($f.Evidence) { $header += "  Evidence: $($f.Evidence)" }
        $lines.Add($header)

        switch ($f.Category) {
            'WorkingDirectory' {
                $wd = if ($f.Recommendation -match "workingDirectory='([^']+)'") { $matches[1] } else { 'VFS/ProgramFilesX64/<App>/' }
                $lines.Add("Add-MsixPsfV2 -PackagePath '$PackagePath' ``")
                $lines.Add("    -Fixups            @() ``")
                $lines.Add("    -WorkingDirectory '$wd' ``")
                $lines.Add("    -Pfx '$Pfx' $passArg")
            }
            { $_ -in 'FileRedirectionFixup', 'ManifestFix:InstalledLocationVirtualization' } {
                # In the package's own folder the manifest setting does it, and
                # PSF is for older builds. Elsewhere only PSF helps.
                $base = _MsixGetOwnFolderWrite -Finding $f
                $mark = ''
                if ($null -ne $base) {
                    $lines.Add("Set-MsixInstalledLocationVirtualization -PackagePath '$PackagePath' -Pfx '$Pfx' $passArg")
                    $lines.Add('# For Windows 10 before 2004 (build 19041), PSF instead:')
                    $mark = '# '
                } else {
                    $base = _MsixGetNamedBase -Recommendation $f.Recommendation
                    if (-not $base) { $base = 'VFS/ProgramFilesX64/<App>/' }
                }
                $lines.Add("${mark}Add-MsixPsfV2 -PackagePath '$PackagePath' ``")
                $lines.Add("$mark    -Fixups @( New-MsixPsfFileRedirectionConfig -Base '$(_MsixEscapeSingleQuote $base)' -Patterns '.*' ) ``")
                $lines.Add("$mark    -Pfx '$Pfx' $passArg")
            }
            'RegLegacyFixups' {
                $lines.Add('# No manifest setting makes HKLM writable. This lets the app open its keys with the rights it has.')
                $lines.Add("# If it must also write there: add New-MsixPsfRegLegacyConfig -Hive HKLM -Type Hklm2Hkcu -Patterns '*' (keys that it creates then go to HKCU, and start empty).")
                $lines.Add("Add-MsixPsfV2 -PackagePath '$PackagePath' ``")
                $lines.Add("    -Fixups @( New-MsixPsfRegLegacyConfig -Hive HKLM -Access Full2MaxAllowed -Patterns 'SOFTWARE\<Vendor>\*' ) ``")
                $lines.Add("    -Pfx '$Pfx' $passArg")
            }
            'MultiApp' {
                $lines.Add("# Multi-app package: ensure every Application id appears in config.json applications[].")
                $lines.Add("# Add-MsixPsfV2 already iterates and creates PsfLauncher{n}.exe per app.")
            }
            'PSF' {
                $lines.Add("# Inspect existing config.json before adding more fixups:")
                $lines.Add("Get-MsixManifest '$PackagePath' | Select-Xml '//Application' | ForEach-Object { `$_.Node.Executable }")
            }
            default {
                $lines.Add("# (manual review) $($f.Recommendation)")
            }
        }
        $lines.Add('')
    }

    if ($i -eq 0) {
        $lines.Add('# No issues detected. Package looks ready to deploy.')
    }
    return ,$lines.ToArray()
}


function Set-MsixProcMonFilterRule {
    <#
        Writes Procmon filter rules to the registry so they are active when
        Process Monitor next launches.  Procmon reads
        HKCU\Software\Sysinternals\Process Monitor\FilterRules (REG_BINARY)
        on startup and applies whatever is stored there.

        Binary layout (Procmon v3+):
          [uint32 ruleCount]
          Per rule:
            [uint32 columnId]  -- alphabetical index from the filter dialog
            [uint32 relationId] -- is=0, is not=1, contains=6, etc.
            [uint32 action]    -- Include=0, Exclude=1
            [uint32 valLen]    -- char count INCLUDING null terminator
            [UTF-16LE bytes]   -- null-terminated string, valLen*2 bytes

        Column IDs used here (Procmon 3.x alphabetical order):
          Process Name = 16   Result = 18

        Returns $true on success, $false on failure (procmon still launches,
        just without pre-set filters).
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([bool])]
    param(
        # One or more process image names to include (e.g. 'myapp.exe').
        [string[]]$ProcessNames,
        # When set, also adds a "Result is not SUCCESS" include rule so only
        # failures are captured.
        [switch]$FailuresOnly
    )

    # Build rule descriptors
    $ruleList = [System.Collections.Generic.List[hashtable]]::new()
    foreach ($pn in $ProcessNames) {
        $ruleList.Add(@{ Col = 16; Rel = 0; Act = 0; Val = $pn })  # Process Name is <pn> Include
    }
    if ($FailuresOnly) {
        $ruleList.Add(@{ Col = 18; Rel = 1; Act = 0; Val = 'SUCCESS' })  # Result is not SUCCESS Include
    }
    if ($ruleList.Count -eq 0) { return $true }

    try {
        $isLE  = [System.BitConverter]::IsLittleEndian
        $u32   = { param($v)
            $b = [System.BitConverter]::GetBytes([uint32]$v)
            if (-not $isLE) { [Array]::Reverse($b) }
            $b
        }

        $bytes = [System.Collections.Generic.List[byte]]::new()
        $bytes.AddRange((& $u32 $ruleList.Count))

        foreach ($r in $ruleList) {
            $valBytes = [System.Text.Encoding]::Unicode.GetBytes($r.Val + "`0")  # null-terminated UTF-16LE
            $valLen   = $valBytes.Length / 2   # length in chars including null
            $bytes.AddRange((& $u32 $r.Col))
            $bytes.AddRange((& $u32 $r.Rel))
            $bytes.AddRange((& $u32 $r.Act))
            $bytes.AddRange((& $u32 $valLen))
            $bytes.AddRange($valBytes)
        }

        $regPath = 'HKCU:\Software\Sysinternals\Process Monitor'
        if (-not $PSCmdlet.ShouldProcess($regPath, 'Set ProcMon filter rules')) { return $false }

        if (-not (Test-Path -LiteralPath $regPath)) { New-Item -Path $regPath -Force | Out-Null }
        Set-ItemProperty -Path $regPath -Name 'FilterRules' -Value $bytes.ToArray() -Type Binary
        return $true
    } catch {
        Write-MsixLog -Level Warning -Message "Could not write Procmon filter rules to registry: $($_.Exception.Message)"
        return $false
    }
}


function Start-MsixDebugSession {
    <#
    .SYNOPSIS
        One-call setup of a debugging session for a problematic MSIX package.

    .DESCRIPTION
        Performs the operator workflow that the MS Learn docs describe manually:

        1. Runs static analysis on the package and prints a numbered list of
           recommended PowerShell commands.
        2. Optionally launches Process Monitor (filtered for the package's
           executable) and DebugView.
        3. Optionally installs the package (-Install) and runs it inside
           Invoke-CommandInDesktopPackage.
        4. Returns the report so it can be saved or further processed.

        Designed to be the first thing an admin runs inside a Windows Sandbox
        after copying the .msix in.

    .PARAMETER PackagePath
        The .msix file under investigation.

    .PARAMETER Install
        Install (or re-install) the package via Add-AppPackage before debugging.

    .PARAMETER LaunchProcMon
        Open the corresponding Sysinternals tool. Auto-installs Procmon if missing.

    .PARAMETER LaunchDebugView
        Open the corresponding Sysinternals tool. Auto-installs Procmon if missing.
    .PARAMETER AddTraceFixup
        Inject the PSF TraceFixup DLL into the package before debugging so that
        file-system and registry failures are emitted via OutputDebugString.
        DebugView is launched automatically when this switch is set.
        Requires -Pfx / -PfxPassword when the package needs re-signing.

    .PARAMETER ProcessName
        Filters Procmon to a specific image name. Auto-detected from the manifest
        when not supplied.

    .PARAMETER OutputDirectory
        Where to write report.html + report.json + recommended-commands.ps1.
        Defaults to a "msix-debug-<pkg>" folder on the desktop.

    .PARAMETER Pfx
        Path to a .pfx file used to re-sign the package after TraceFixup
        injection. Interpolated into recommended-commands.ps1 so the operator
        can re-run signing manually if needed.

    .PARAMETER PfxPassword
        [SecureString] password for the PFX. The actual password value is
        NEVER written to the generated recommended-commands.ps1 — the file
        contains a (Read-Host -AsSecureString) placeholder instead.

    .OUTPUTS
        [pscustomobject] with Report, OutputDirectory, ReportHtml, ReportJson,
        and RecommendedFile (path to recommended-commands.ps1).

    .EXAMPLE
        # Procmon-based debug workflow: install, capture, view in Procmon + DebugView.
        Start-MsixDebugSession -PackagePath C:\Drop\app.msix `
            -Install -LaunchProcMon -LaunchDebugView

    .EXAMPLE
        # PSF TraceFixup path (no Procmon required). The injected DLL emits
        # failures via OutputDebugString, captured live in DebugView.
        $pw = Read-Host -AsSecureString -Prompt 'PFX password'
        Start-MsixDebugSession -PackagePath C:\Drop\app.msix -Install -AddTraceFixup `
            -Pfx C:\certs\debug.pfx -PfxPassword $pw

    .EXAMPLE
        # Full sandbox workflow: cert generation -> sandbox config -> launch.
        # Start-MsixSandbox -AutoSign chains everything below for you.
        $cert  = New-MsixSelfSignedCertificate -PackagePath C:\Drop\broken.msix
        $wsb   = New-MsixSandboxConfig -DropFolder C:\Drop -PackageName broken.msix `
                                       -CertPath $cert.CertPath
        Start-Process -FilePath $wsb
        # Inside the sandbox the bootstrap auto-calls:
        #   Start-MsixDebugSession -PackagePath C:\msix-drop\broken.msix `
        #       -Install -LaunchProcMon -LaunchDebugView
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [switch]$Install,
        [switch]$LaunchProcMon,
        [switch]$LaunchDebugView,
        [switch]$AddTraceFixup,
        [string]$ProcessName,
        [string]$OutputDirectory,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    if (-not $PSCmdlet.ShouldProcess($PackagePath, 'Start MSIX Debug Session')) { return }

    $fileinfo = Get-Item -LiteralPath $PackagePath
    if (-not $OutputDirectory) {
        $OutputDirectory = Join-Path ([Environment]::GetFolderPath('Desktop')) "msix-debug-$($fileinfo.BaseName)"
    }
    New-Item -Path $OutputDirectory -ItemType Directory -Force | Out-Null

    Write-MsixLog -Level Info -Message "=== MSIX Debug Session: $($fileinfo.Name) ==="
    Write-MsixLog -Level Info -Message "Output: $OutputDirectory"

    # 0) Auto-detect target process name from manifest when not supplied by caller
    if (-not $ProcessName) {
        try {
            $mf  = Get-MsixManifest -Path $PackagePath
            $app = Get-MsixManifestApplication $mf
            if ($app) {
                $exeAttr = $app.GetAttribute('Executable')
                if ($exeAttr) { $ProcessName = [System.IO.Path]::GetFileName($exeAttr) }
            }
        } catch {
            Write-MsixLog -Level Warning -Message "Could not auto-detect process name from manifest: $($_.Exception.Message)"
        }
    }
    if ($ProcessName) { Write-MsixLog -Level Info -Message "Target process: $ProcessName" }

    # 1) Analysis
    #
    # Pass -Pfx through so the generated recommendation uses the real cert
    # path. We intentionally do NOT pass the SecureString password — the
    # recommendation always emits a (Read-Host -AsSecureString) placeholder
    # so the operator re-enters the secret at run time. The actual password
    # value must never reach disk.
    $report   = Invoke-MsixInvestigation -PackagePath $PackagePath
    $recArgs  = @{ Report = $report; PackagePath = $PackagePath }
    if ($Pfx) { $recArgs['Pfx'] = $Pfx }
    $commands = Get-MsixDebugRecommendation @recArgs

    # Structured output -- both JSON (programmable) and HTML (human-readable).
    # The old report.txt rendered nested objects as @{Foo=...; Bar=...} which
    # was unreadable; ConvertTo-MsixReportHtml fans the Findings array into a
    # real <table> and embeds the recommended commands as a code block.
    $jsonPath = Join-Path -Path $OutputDirectory -ChildPath 'report.json'
    $htmlPath = Join-Path -Path $OutputDirectory -ChildPath 'report.html'
    $cmdsPath = Join-Path -Path $OutputDirectory -ChildPath 'recommended-commands.ps1'

    # Deterministic encoding across 5.1 and 7 (issue #146): no BOM for the
    # machine-parsed JSON/HTML, BOM for the generated .ps1 so Windows PowerShell
    # 5.1 does not read its non-ASCII content as CP-1252.
    _MsixWriteUtf8 -Path $jsonPath -Text ($report | ConvertTo-Json -Depth 12)
    _MsixWriteUtf8 -Path $cmdsPath -Text (($commands) -join [Environment]::NewLine) -WithBom
    _MsixWriteUtf8 -Path $htmlPath -Text (ConvertTo-MsixReportHtml -Report $report -Commands $commands -PackagePath $PackagePath)

    Write-Information ''
    Write-Information '────────────────────────────────────────────────────────────────────'
    Write-Information ' RECOMMENDED COMMANDS (also saved to recommended-commands.ps1)'
    Write-Information '────────────────────────────────────────────────────────────────────'
    $commands | ForEach-Object { Write-Information $_ }
    Write-Information '────────────────────────────────────────────────────────────────────'
    Write-Information ''

    # 2) PSF TraceFixup injection (before install so the installed copy carries it)
    if ($AddTraceFixup) {
        Write-MsixLog -Level Info -Message "Injecting PSF TraceFixup (filesystem + registry allFailures)…"
        $traceFixup = New-MsixPsfTraceConfig -FilesystemLevel allFailures -RegistryLevel allFailures
        $psfArgs = @{
            PackagePath = $fileinfo.FullName
            Fixups      = @($traceFixup)
        }
        if ($Pfx)         { $psfArgs['Pfx']         = $Pfx }
        if ($PfxPassword) { $psfArgs['PfxPassword']  = $PfxPassword }
        Add-MsixPsfV2 @psfArgs
        Write-MsixLog -Level Info -Message 'TraceFixup injected. Failed calls will appear in DebugView; File > Save As there makes the log for Get-MsixCompatibilityReport -TraceLogPath.'
        $LaunchDebugView = $true   # DebugView is the capture sink for TraceFixup output
    }

    # 3) Install
    if ($Install) {
        Write-MsixLog -Level Info -Message "Installing package…"
        Add-AppPackage -Path $fileinfo.FullName -ForceApplicationShutdown -ErrorAction Stop
    }

    # 4) Procmon
    if ($LaunchProcMon) {
        $procmon = Resolve-MsixProcMonPath
        if (-not $procmon) {
            Write-MsixLog -Level Info -Message "Process Monitor not found; downloading."
            Install-MsixProcMon | Out-Null
            $procmon = Resolve-MsixProcMonPath
        }
        if ($procmon) {
            # Pre-configure filter rules in registry before launch (best-effort)
            if ($ProcessName) {
        $filtered = Set-MsixProcMonFilterRule -ProcessNames @($ProcessName)
                if ($filtered) {
                    Write-MsixLog -Level Info -Message "Procmon filter set: Process Name is '$ProcessName'"
                } else {
                    Write-MsixLog -Level Warning -Message "Could not pre-set Procmon filter; set manually: Process Name is '$ProcessName'"
                }
            }

            $pmlPath = Join-Path -Path $OutputDirectory -ChildPath 'capture.pml'
            $pmArgs  = @('/AcceptEula', '/Quiet', '/Minimized', '/BackingFile', "`"$pmlPath`"")
            Start-Process -FilePath $procmon -ArgumentList $pmArgs
            Write-MsixLog -Level Info -Message "Process Monitor capturing to $pmlPath"
            Write-Information "  Stop later with: Start-Process -FilePath '$procmon' -ArgumentList '/Terminate'"
        }
    }

    # 5) DebugView -- auto-install on miss (mirrors the Procmon path above)
    if ($LaunchDebugView) {
        $dv = Resolve-MsixDebugViewPath
        if (-not $dv) {
            Write-MsixLog -Level Info -Message 'DebugView not found; downloading from Sysinternals.'
            try {
                Install-MsixDebugView | Out-Null
                $dv = Resolve-MsixDebugViewPath
            } catch {
                Write-MsixLog -Level Warning -Message "DebugView install failed: $($_.Exception.Message)"
            }
        }
        if ($dv) {
            Start-Process -FilePath $dv
            Write-MsixLog -Level Info -Message "DebugView launched: $dv"
        } else {
            Write-MsixLog -Level Warning -Message 'DebugView not found. Run Install-MsixDebugView or set $env:MSIX_DEBUGVIEW_PATH manually.'
        }
    }

    return [pscustomobject]@{
        Report           = $report
        OutputDirectory  = $OutputDirectory
        ReportHtml       = $htmlPath
        ReportJson       = $jsonPath
        RecommendedFile  = $cmdsPath
    }
}


function ConvertTo-MsixReportHtml {
    <#
    .SYNOPSIS
        Renders a compatibility report into a standalone HTML page with
        sortable tables for Findings, embedded RecommendedCommands as a code
        block, and links back to the package + raw JSON.

    .DESCRIPTION
        Self-contained HTML (inline CSS, no external dependencies) so the
        operator can copy it out of the sandbox / debug folder and open it
        anywhere.

    .PARAMETER Report
        Output of Invoke-MsixInvestigation / Get-MsixCompatibilityReport.

    .PARAMETER Commands
        Output of Get-MsixDebugRecommendation (string array).

    .PARAMETER PackagePath
        Original .msix path; included in the header.

    .OUTPUTS
        [string] — full HTML document (UTF-8). Pipe to Set-Content to write a
        report.html, or pass to Out-File / Set-Clipboard.

    .EXAMPLE
        # Render an investigation report to a standalone HTML file.
        $report = Invoke-MsixInvestigation -PackagePath C:\drop\app.msix
        $cmds   = Get-MsixDebugRecommendation -Report $report
        ConvertTo-MsixReportHtml -Report $report -Commands $cmds -PackagePath C:\drop\app.msix |
            Set-Content C:\drop\report.html
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)] $Report,
        [string[]]$Commands,
        [string]$PackagePath
    )

    function _Esc([string]$s) {
        if ($null -eq $s) { return '' }
        ($s -replace '&','&amp;') -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
    }

    $sb = [System.Text.StringBuilder]::new()
    [void]$sb.AppendLine('<!doctype html><html lang="en"><head><meta charset="utf-8">')
    [void]$sb.AppendLine("<title>MSIX Debug Report -- $(_Esc (Split-Path -Path $PackagePath -Leaf))</title>")
    [void]$sb.AppendLine(@'
<style>
:root { color-scheme: light dark; }
body { font: 14px/1.5 system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
       margin: 2em auto; max-width: 1100px; padding: 0 1em; }
h1 { border-bottom: 2px solid #888; padding-bottom: .25em; }
h2 { margin-top: 2em; }
table { border-collapse: collapse; width: 100%; margin: .5em 0 1.5em; }
th, td { border: 1px solid #888; padding: .35em .6em; text-align: left;
         vertical-align: top; }
th { background: #eee; }
@media (prefers-color-scheme: dark) {
  th { background: #333; }
  body { background: #1e1e1e; color: #ddd; }
  td, th { border-color: #555; }
}
.sev-Error    { color: #b00020; font-weight: 600; }
.sev-Warning  { color: #b25e00; font-weight: 600; }
.sev-Info     { color: #555; }
pre { background: #111; color: #eee; padding: 1em; border-radius: 6px;
      overflow-x: auto; white-space: pre-wrap; }
code { font: 13px/1.4 Consolas, Menlo, monospace; }
.meta { color: #666; font-size: 12px; }
.kv { display: grid; grid-template-columns: 9em 1fr; gap: .25em 1em; }
</style>
'@)
    [void]$sb.AppendLine('</head><body>')

    [void]$sb.AppendLine("<h1>MSIX Debug Report</h1>")
    [void]$sb.AppendLine('<div class="meta">')
    [void]$sb.AppendLine("Package: <code>$(_Esc $PackagePath)</code><br>")
    [void]$sb.AppendLine("Generated: $(_Esc ([DateTime]::Now.ToString('o')))<br>")
    [void]$sb.AppendLine('</div>')

    # --- Findings ---
    $findings = @($Report.Findings)
    [void]$sb.AppendLine("<h2>Findings ($($findings.Count))</h2>")
    if ($findings) {
        [void]$sb.AppendLine('<table><tr><th>#</th><th>Severity</th><th>Category</th><th>AppId</th><th>Symptom</th><th>Recommendation</th><th>Evidence</th></tr>')
        $i = 0
        foreach ($f in $findings) {
            $i++
            $sev = _Esc $f.Severity
            [void]$sb.AppendLine("<tr><td>$i</td><td class=""sev-$sev"">$sev</td><td>$(_Esc $f.Category)</td><td>$(_Esc $f.AppId)</td><td>$(_Esc $f.Symptom)</td><td>$(_Esc $f.Recommendation)</td><td>$(_Esc $f.Evidence)</td></tr>")
        }
        [void]$sb.AppendLine('</table>')
    } else {
        [void]$sb.AppendLine('<p><em>No findings — package looks ready to deploy.</em></p>')
    }

    # --- Recommended commands ---
    if ($Commands -and $Commands.Count -gt 0) {
        [void]$sb.AppendLine('<h2>Recommended commands</h2>')
        [void]$sb.AppendLine('<p>Copy-paste these into PowerShell, or use the bundled <code>recommended-commands.ps1</code>.</p>')
        [void]$sb.AppendLine('<pre><code>')
        foreach ($c in $Commands) { [void]$sb.AppendLine((_Esc $c)) }
        [void]$sb.AppendLine('</code></pre>')
    }

    # --- Suggested fixups (raw) ---
    if ($Report.SuggestedFixups) {
        [void]$sb.AppendLine('<h2>Suggested fixups (raw)</h2>')
        [void]$sb.AppendLine('<pre><code>')
        [void]$sb.AppendLine((_Esc ($Report.SuggestedFixups | ConvertTo-Json -Depth 10)))
        [void]$sb.AppendLine('</code></pre>')
    }

    # --- ProcMon log path ---
    if ($Report.ProcMonLog) {
        [void]$sb.AppendLine('<h2>Process Monitor capture</h2>')
        [void]$sb.AppendLine("<p><code>$(_Esc $Report.ProcMonLog)</code></p>")
    }

    [void]$sb.AppendLine('<p class="meta">Full structured data: <code>report.json</code></p>')
    [void]$sb.AppendLine('</body></html>')
    return $sb.ToString()
}


function New-MsixSandboxConfig {
    <#
    .SYNOPSIS
        Generates a Windows Sandbox (.wsb) configuration that maps the module
        + target .msix into the sandbox, installs the Windows App Runtime +
        DesktopAppInstaller (which the default sandbox image lacks), optionally
        trusts a self-signed certificate, then runs Start-MsixDebugSession.

    .DESCRIPTION
        Workflow:

          1. Operator drops the .msix in <DropFolder>.
          2. Operator runs:
                Start-MsixSandbox -DropFolder C:\drop -PackageName broken.msix
          3. The sandbox bootstrap script:
               a. Installs WindowsAppRuntimeInstall-x64.exe (silent)
               b. Adds Microsoft.DesktopAppInstaller.msixbundle
               c. (optional) Imports the self-signed cert into LocalMachine\Root
                  + TrustedPeople so the package will install
               d. Imports this module and runs Start-MsixDebugSession

        The .wsb maps an extra read-only folder (`runtime`) that contains the
        AppRuntime cache (see Initialize-MsixToolchain), and optionally a
        certificate file.

    .PARAMETER DropFolder
        Host folder containing the .msix to debug. Mapped read-write.

    .PARAMETER PackageName
        Filename inside DropFolder.

    .PARAMETER ModulePath
        Module folder on the host. Defaults to the running module folder.

    .PARAMETER RuntimePath
        Folder containing DesktopAppInstaller msixbundle + WindowsAppRuntime
        installer (cached by Install-MsixAppRuntime). Defaults to
        $ToolsRoot\runtime; auto-populated if missing.

    .PARAMETER CertPath
        Optional path to a .cer file (public part of a self-signed cert) that
        the bootstrap should trust before installing the package.

    .PARAMETER OutputPath
        Where to write the .wsb. Defaults to "$DropFolder\msix-debug.wsb".

    .PARAMETER vGPU
        Enable the sandbox virtual GPU. Default $true.

    .PARAMETER Networking
        Enable sandbox networking. Default $true. Set $false for a
        no-network forensic environment.

    .OUTPUTS
        [string] — full path to the generated .wsb file. Pass to Start-Process
        (or Start-MsixSandbox -ConfigPath) to launch.

    .EXAMPLE
        # The package was signed with a self-signed cert (cert.cer next to .msix)
        $wsb = New-MsixSandboxConfig -DropFolder C:\drop -PackageName broken.msix `
                                     -CertPath C:\drop\debug-cert.cer
        Start-Process -FilePath $wsb

    .EXAMPLE
        # No network, no GPU: forensic capture environment.
        New-MsixSandboxConfig -DropFolder C:\drop -PackageName broken.msix `
                              -vGPU $false -Networking $false
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param(
        [Parameter(Mandatory)]
        [string]$DropFolder,
        [Parameter(Mandatory)]
        [string]$PackageName,
        [string]$ModulePath,
        [string]$RuntimePath,
        [string]$CertPath,
        [string]$OutputPath,
        [bool]$vGPU = $true,
        [bool]$Networking = $true
    )

    if (-not (Test-Path -LiteralPath $DropFolder)) { throw "DropFolder not found: $DropFolder" }
    $msix = Join-Path -Path $DropFolder -ChildPath $PackageName
    if (-not (Test-Path -LiteralPath $msix)) { throw "Package not in drop folder: $msix" }

    if (-not $ModulePath)  { $ModulePath  = $PSScriptRoot }
    if (-not $RuntimePath) {
        # Auto-cache runtime installers if not provided
        $runtimeResult = Update-MsixAppRuntime
        $RuntimePath   = $runtimeResult.Path
    }
    if (-not (Test-Path -LiteralPath $RuntimePath)) {
        throw "RuntimePath not found: $RuntimePath. Run Install-MsixAppRuntime first."
    }

    # ── Pre-flight: discover what WindowsAppRuntime channels the package
    #    actually declares as dependencies, and ensure they are cached.
    #    Otherwise the sandbox install fails with HRESULT 0x80073CF3.
    try {
        $required = @(Get-MsixRequiredAppRuntimeChannel -PackagePath $msix)
        if ($required) {
            Write-MsixLog -Level Info -Message "Package requires WindowsAppRuntime channels: $($required -join ', ')"
            $missing = $required | Where-Object {
                -not (Test-Path -LiteralPath (Join-Path -Path $RuntimePath -ChildPath "WindowsAppRuntimeInstall-x64-$_.exe"))
            }
            if ($missing) {
                Write-MsixLog -Level Info -Message "Caching missing channels: $($missing -join ', ')"
                Install-MsixAppRuntime -Destination $RuntimePath -Channels $missing | Out-Null
            }
        }
    } catch {
        Write-MsixLog -Level Warning -Message "Could not pre-detect WindowsAppRuntime dependencies: $($_.Exception.Message)"
    }
    if ($CertPath -and -not (Test-Path -LiteralPath $CertPath)) {
        throw "CertPath not found: $CertPath"
    }

    if (-not $OutputPath) {
        $OutputPath = Join-Path -Path $DropFolder -ChildPath 'msix-debug.wsb'
    }

    # Cert handling: if specified, copy into drop folder so the sandbox sees it
    $certFileInSandbox = ''
    if ($CertPath) {
        $certLeaf = Split-Path -Path $CertPath -Leaf
        $certTarget = Join-Path -Path $DropFolder -ChildPath $certLeaf
        if ((Resolve-Path -LiteralPath $CertPath).Path -ne (Resolve-Path -LiteralPath $certTarget -ErrorAction SilentlyContinue).Path) {
            Copy-Item -LiteralPath $CertPath -Destination $certTarget -Force
        }
        $certFileInSandbox = "C:\msix-drop\$certLeaf"
    }

    # Bootstrap script (PowerShell, runs inside sandbox)
    $bootstrap = Join-Path -Path $DropFolder -ChildPath 'sandbox-bootstrap.ps1'
    $certBlock = if ($certFileInSandbox) { @"

# 3. Trust the self-signed signing certificate so the package will install
Write-Host '==> Trusting signing certificate' -ForegroundColor Cyan
Import-Certificate -FilePath '$(_MsixEscapeSingleQuote $certFileInSandbox)' -CertStoreLocation 'Cert:\LocalMachine\Root'        | Out-Null
Import-Certificate -FilePath '$(_MsixEscapeSingleQuote $certFileInSandbox)' -CertStoreLocation 'Cert:\LocalMachine\TrustedPeople' | Out-Null
"@ } else { '' }

    $bootstrapScript = @"
# Auto-generated by New-MsixSandboxConfig
`$ErrorActionPreference = 'Stop'
Set-ExecutionPolicy -Scope Process Bypass -Force

# 1. Install every WindowsAppRuntime channel we cached. The package may
#    pin a specific channel (e.g. Notepad 8.9.x pins 1.4); installing
#    only the latest fails with HRESULT 0x80073CF3 because the runtime
#    versions are SIDE-BY-SIDE -- newer doesn't satisfy older deps.
Write-Host '==> Installing all WindowsAppRuntime channels' -ForegroundColor Cyan
Get-ChildItem 'C:\msix-runtime\WindowsAppRuntimeInstall-x64*.exe' -File |
    Sort-Object Name |
    ForEach-Object {
        Write-Host "    - `$(`$_.Name)" -ForegroundColor DarkGray
        `$proc = Start-Process -FilePath `$_.FullName ``
                              -Wait -PassThru
        if (`$proc.ExitCode -ne 0) {
            Write-Warning "Runtime installer `$(`$_.Name) exited with `$(`$proc.ExitCode)"
        }
    }

# 2. Install DesktopAppInstaller msixbundle (provides the AppInstaller UI
#    handler + winget; required for .msix double-click installs to work
#    in default Win11 Sandbox, which doesn't ship it).
Write-Host '==> Installing DesktopAppInstaller' -ForegroundColor Cyan
try {
    Add-AppPackage -Path 'C:\msix-runtime\Microsoft.DesktopAppInstaller.msixbundle' ``
                   -ForceApplicationShutdown -ErrorAction Stop
} catch {
    Write-Warning "DesktopAppInstaller install failed: `$(`$_.Exception.Message)"
    Write-Warning 'Continuing anyway -- Add-AppPackage of the target .msix may still work.'
}
$certBlock

# 4. Load module and run the debug session
Write-Host '==> Loading MSIX module and starting debug session' -ForegroundColor Cyan
Import-Module 'C:\msix-module\MSIX.psm1' -Force
# Skip everything that needs network; the host already pre-cached anything
# the sandbox needs in C:\msix-runtime.
Initialize-MsixToolchain -Skip Sdk,Psf,Procmon,DebugView,MsixMgr,Runtime | Out-Null

Start-MsixDebugSession ``
    -PackagePath     'C:\msix-drop\$(_MsixEscapeSingleQuote $PackageName)' ``
    -Install         ``
    -LaunchProcMon   ``
    -LaunchDebugView ``
    -OutputDirectory 'C:\msix-drop\debug-output'

Read-Host 'Press Enter to close the sandbox session'
"@
    # BOM: this is a generated .ps1. Windows PowerShell 5.1 reads a BOM-less
    # UTF-8 file as CP-1252, which corrupts non-ASCII content (issue #146).
    _MsixWriteUtf8 -Path $bootstrap -Text $bootstrapScript -WithBom

    # .cmd wrapper because LogonCommand wants a single argv
    $cmdWrap = Join-Path -Path $DropFolder -ChildPath 'sandbox-bootstrap.cmd'
    "powershell.exe -NoExit -ExecutionPolicy Bypass -File ""C:\msix-drop\sandbox-bootstrap.ps1""" |
        Set-Content -Path $cmdWrap -Encoding ascii

    $vgpuTxt = if ($vGPU)       { 'Enable' } else { 'Disable' }
    $netTxt  = if ($Networking) { 'Default' } else { 'Disable' }

    $wsb = @"
<Configuration>
  <VGpu>$vgpuTxt</VGpu>
  <Networking>$netTxt</Networking>
  <MappedFolders>
    <MappedFolder>
      <HostFolder>$DropFolder</HostFolder>
      <SandboxFolder>C:\msix-drop</SandboxFolder>
      <ReadOnly>false</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$ModulePath</HostFolder>
      <SandboxFolder>C:\msix-module</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
    <MappedFolder>
      <HostFolder>$RuntimePath</HostFolder>
      <SandboxFolder>C:\msix-runtime</SandboxFolder>
      <ReadOnly>true</ReadOnly>
    </MappedFolder>
  </MappedFolders>
  <LogonCommand>
    <Command>C:\msix-drop\sandbox-bootstrap.cmd</Command>
  </LogonCommand>
</Configuration>
"@
    # No BOM: Windows Sandbox parses the .wsb as XML (issue #146).
    _MsixWriteUtf8 -Path $OutputPath -Text $wsb
    Write-MsixLog -Level Info -Message "Sandbox config: $OutputPath"
    Write-MsixLog -Level Info -Message "Bootstrap:      $bootstrap"

    return $OutputPath
}


function Start-MsixSandbox {
    <#
    .SYNOPSIS
        Generates a sandbox config (if not provided) and launches Windows Sandbox.

    .DESCRIPTION
        When -AutoSign is set and the package is unsigned (or its signature
        chain won't validate inside a fresh sandbox), the function:

          1. Generates a self-signed certificate with the manifest's Publisher
             as the subject.
          2. Re-signs the .msix with it.
          3. Exports the public .cer.
          4. Passes the .cer to New-MsixSandboxConfig so the bootstrap installs
             it into LocalMachine\Root + TrustedPeople before installing the
             package.

    .PARAMETER DropFolder
        Host folder containing the .msix to debug. Required unless -ConfigPath
        is given. Forwarded to New-MsixSandboxConfig.

    .PARAMETER PackageName
        Filename inside DropFolder. Required unless -ConfigPath is given.
        Forwarded to New-MsixSandboxConfig.

    .PARAMETER ConfigPath
        Use an existing .wsb file instead of generating one.

    .PARAMETER AutoSign
        If the package isn't signed (or the signature chain won't validate),
        auto-generate a self-signed cert that matches the manifest Publisher
        and use it to sign the package + trust it in the sandbox.

    .PARAMETER AddTraceFixup
        Inject the PSF TraceFixup DLL into the package before launching the
        sandbox.  When -AutoSign is also set, TraceFixup is injected first
        (without signing) and then auto-sign covers the modified package in a
        single pass — no double-signing required.  When -AutoSign is NOT set,
        -Pfx / -PfxPassword must be supplied for the re-sign step.

    .PARAMETER CertPath
        Bring your own .cer file to trust in the sandbox (instead of
        -AutoSign generating one).

    .PARAMETER Pfx
        Path to a .pfx for re-signing the modified package when -AddTraceFixup
        is used WITHOUT -AutoSign.

    .PARAMETER PfxPassword
        [SecureString] password matching -Pfx. Required when -Pfx is given
        and the PFX is protected by a password.

    .EXAMPLE
        # Fast path: auto-sign, inject TraceFixup, launch sandbox + DebugView.
        Start-MsixSandbox -DropFolder C:\drop -PackageName broken.msix `
            -AutoSign -AddTraceFixup

    .EXAMPLE
        # Re-launch a previously generated sandbox config.
        Start-MsixSandbox -ConfigPath C:\drop\msix-debug.wsb

    .EXAMPLE
        # Use a pre-existing signing cert + inject TraceFixup.
        $pw = Read-Host -AsSecureString -Prompt 'PFX password'
        Start-MsixSandbox -DropFolder C:\drop -PackageName broken.msix `
            -AddTraceFixup -Pfx C:\certs\debug.pfx -PfxPassword $pw
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [string]$DropFolder,
        [string]$PackageName,
        [string]$ConfigPath,
        [switch]$AutoSign,
        [switch]$AddTraceFixup,
        [string]$CertPath,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    if (-not (Get-Command WindowsSandbox.exe -ErrorAction SilentlyContinue)) {
        throw 'Windows Sandbox not installed. Enable the optional feature: Enable-WindowsOptionalFeature -Online -FeatureName Containers-DisposableClientVM -All'
    }

    if (-not $ConfigPath) {
        if (-not $DropFolder -or -not $PackageName) {
            throw '-DropFolder and -PackageName are required if -ConfigPath is not given.'
        }

        $msix              = Join-Path -Path $DropFolder -ChildPath $PackageName
        $effectiveCertPath = $CertPath

        # Inject TraceFixup BEFORE signing so the auto-sign (or caller-supplied
        # cert) covers the modified package in a single pass.
        if ($AddTraceFixup) {
            Write-MsixLog -Level Info -Message 'Injecting PSF TraceFixup (filesystem + registry allFailures)…'
            $traceFixup = New-MsixPsfTraceConfig -FilesystemLevel allFailures -RegistryLevel allFailures
            $psfArgs    = @{
                PackagePath = $msix
                Fixups      = @($traceFixup)
            }
            if ($AutoSign) {
                # Defer signing — auto-sign block below will cover this
                $psfArgs['SkipSigning'] = $true
            } else {
                if ($Pfx)         { $psfArgs['Pfx']         = $Pfx }
                if ($PfxPassword) { $psfArgs['PfxPassword']  = $PfxPassword }
            }
            Add-MsixPsfV2 @psfArgs
            Write-MsixLog -Level Info -Message 'TraceFixup injected. DebugView inside the sandbox will capture its output.'
        }

        if ($AutoSign -and -not $effectiveCertPath) {
            $needsSelfSign = (Test-MsixSignature -PackagePath $msix).NeedsSelfSign
            if ($needsSelfSign) {
                Write-MsixLog -Level Info -Message 'Package signature missing/invalid; generating self-signed cert and re-signing.'
                $signed = Invoke-MsixSelfSign -PackagePath $msix
                $effectiveCertPath = $signed.CertPath
            } else {
                Write-MsixLog -Level Info -Message 'Package signature is valid; skipping self-sign.'
            }
        }

        $cfgArgs = @{
            DropFolder  = $DropFolder
            PackageName = $PackageName
        }
        if ($effectiveCertPath) { $cfgArgs['CertPath'] = $effectiveCertPath }
        $ConfigPath = New-MsixSandboxConfig @cfgArgs
    }

    if (-not $PSCmdlet.ShouldProcess($ConfigPath, 'Launch Windows Sandbox')) { return }
    Write-MsixLog -Level Info -Message "Launching Windows Sandbox with $ConfigPath"
    Start-Process -FilePath 'WindowsSandbox.exe' -ArgumentList "`"$ConfigPath`""
}


# Backward-compatible plural aliases
Set-Alias Get-MsixDebugRecommendations Get-MsixDebugRecommendation
