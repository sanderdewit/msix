# =============================================================================
# MSIX auto-fix orchestrators (split from MSIX.Heuristics.ps1 in issue #38)
# -----------------------------------------------------------------------------
# Invoke-MsixAutoFix chains a heuristic curated set of mutators.
# Invoke-MsixAutoFixFromAnalysis plans the same set from an analyzer
# report (Get-MsixStaticAnalysis / Get-MsixCompatibilityReport).
# Mutators live in MSIX.PackageMutators.ps1; scanners in MSIX.Scanners.ps1.
# =============================================================================

#region AutoFix orchestrator -----------------------------------------------

function Invoke-MsixAutoFix {
    <#
    .SYNOPSIS
        Runs a curated set of heuristic auto-fixes against a package in a
        deterministic order, signing only at the very end.

    .DESCRIPTION
        Stages (applied in a staged, deterministic order):

          PrePsf
            - RemoveUninstallers      strip uninstall*.exe and friends
            - RemoveUpdaters          strip auto-updater binaries + Tasks XMLs
            - BumpVersion             bump the package version
          Recommended
            - AddCapabilities         add common capabilities
            - AddAliases              register AppExecutionAlias for top-level exes
            - InjectPsf               run Add-MsixPsfV2 with the fixups you supply
            - BundleVcRuntimes        copy missing VC runtime DLLs in

        Every stage writes back into the SAME file (or -OutputPath if set) and
        passes -SkipSigning so we sign once at the end. Use -DryRun to see
        which stages would fire without mutating the package.

    .PARAMETER PackagePath
        The .msix to mutate.

    .PARAMETER Capabilities
        Names to add via Add-MsixCapability (rescap or standard, looked up
        against Get-MsixKnownCapability).

    .PARAMETER PsfFixups
        Forwarded to Add-MsixPsfV2.

    .PARAMETER PsfAppOptions
        Forwarded to Add-MsixPsfV2.

    .PARAMETER PsfWorkingDirectory
        Forwarded to Add-MsixPsfV2.

    .PARAMETER PsfAdditionalFiles
        Forwarded to Add-MsixPsfV2.
    .PARAMETER AddAliases
        If set, runs Add-MsixAlias for top-level user-facing executables.
        When -AliasAppIds is supplied, aliases are added only for those apps;
        otherwise Get-MsixAliasCandidate selects candidates automatically and
        skips apps that already have an alias.

    .PARAMETER AliasAppIds
        Optional list of Application IDs to alias. Implies -AddAliases.
        When omitted, Get-MsixAliasCandidate makes the selection.

    .PARAMETER VcRuntimeSourceFolder
        If set, runs Add-MsixVcRuntimeBundle with this source folder.

    .PARAMETER SplashImagePath
        Obsolete, and ignored with a warning: PSF has no splash screen.

    .PARAMETER SplashAppId
        Obsolete, and ignored.

    .PARAMETER VersionBumpComponent
        If set, runs Update-MsixPackageVersion before any other stage.

    .PARAMETER RemoveUninstallers
        If $true, strips uninstaller-looking files first.

    .PARAMETER RemoveUpdaters
        If $true, strips auto-updater binaries and scheduled-task XMLs.

    .PARAMETER OutputPath
        If set, all writes go here instead of overwriting -PackagePath.

    .PARAMETER DryRun
        Report which stages would fire, then return — no mutation, no signing.

    .PARAMETER Pfx
        Signing certificate for the final pass.

    .PARAMETER PfxPassword
        Signing certificate for the final pass.
    .EXAMPLE
        Invoke-MsixAutoFix -PackagePath app.msix `
            -RemoveUninstallers `
            -Capabilities runFullTrust,internetClient `
            -PsfFixups @( New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log' ) `
            -VersionBumpComponent Build `
            -Pfx cert.pfx -PfxPassword 'P@ss'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSReviewUnusedParameter', '',
        Justification = 'Parameters are captured by the per-stage scriptblocks built up via _Stage.')]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,

        # PrePsf stage
        [switch]$RemoveUninstallers,
        [switch]$RemoveUpdaters,
        [switch]$RemoveDesktopShortcuts,
        [ValidateSet('Major','Minor','Build','Revision')]
        [string]$VersionBumpComponent,

        # Recommended stage
        [string[]]$Capabilities,
        [switch]$AddFontExtension,
        [switch]$AddAliases,
        [string[]]$AliasAppIds,
        [hashtable[]]$PsfFixups,
        [hashtable[]]$PsfAppOptions,
        [string]$PsfWorkingDirectory,
        [string[]]$PsfAdditionalFiles,
        [string]$VcRuntimeSourceFolder,

        # Obsolete: PSF has no splash screen
        [string]$SplashImagePath,
        [ValidatePattern(
            '^[A-Za-z_][A-Za-z0-9_.-]*$'
        )]
        [string]$SplashAppId,

        # Output / signing
        [string]$OutputPath,
        [switch]$DryRun,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    $stages = [System.Collections.Generic.List[object]]::new()
    function _Stage([string]$Name, [scriptblock]$Action) {
        $stages.Add([pscustomobject]@{ Name = $Name; Action = $Action })
    }

    # All intermediate stages must write through OutputPath if set so the
    # original is preserved; subsequent stages then read from OutputPath.
    $current = $PackagePath
    if ($OutputPath -and -not $DryRun) {
        Copy-Item -LiteralPath $PackagePath -Destination $OutputPath -Force
        $current = $OutputPath
    }

    if ($RemoveUninstallers) {
        _Stage 'PrePsf:RemoveUninstallers' {
            Remove-MsixUninstallerArtifact -PackagePath $current -SkipSigning
        }
    }
    if ($RemoveUpdaters) {
        _Stage 'PrePsf:RemoveUpdaters' {
            Remove-MsixUpdaterArtifact -PackagePath $current -SkipSigning
        }
    }
    if ($RemoveDesktopShortcuts) {
        _Stage 'PrePsf:RemoveDesktopShortcuts' {
            Remove-MsixDesktopShortcut -PackagePath $current -SkipSigning
        }
    }
    if ($VersionBumpComponent) {
        _Stage 'PrePsf:BumpVersion' {
            Update-MsixPackageVersion -PackagePath $current -Component $VersionBumpComponent -SkipSigning
        }
    }
    if ($Capabilities) {
        _Stage 'Recommended:AddCapabilities' {
            Add-MsixCapability -PackagePath $current -Names $Capabilities -SkipSigning
        }
    }
    if ($AddFontExtension) {
        _Stage 'Recommended:AddFontExtension' {
            $fonts = Get-MsixFontCandidate -PackagePath $current
            if ($fonts) {
                Add-MsixFontExtension -PackagePath $current -FontPaths @($fonts | Select-Object -ExpandProperty Path) -SkipSigning
            } else {
                Write-MsixLog -Level Info -Message 'AddFontExtension: no font files found in package.'
            }
        }
    }
    if ($AddAliases -or $AliasAppIds) {
        _Stage 'Recommended:AddAliases' {
            # If explicit AliasAppIds were supplied, honour them; otherwise let
            # Get-MsixAliasCandidate pick the top-level user-facing executables.
            if ($AliasAppIds) {
                Add-MsixAlias -PackagePath $current -AppIds $AliasAppIds -SkipSigning
            } else {
                $candidates = @(Get-MsixAliasCandidate -PackagePath $current |
                    Where-Object { -not $_.AlreadyHasAlias })
                if ($candidates) {
                    Add-MsixAlias -PackagePath $current `
                        -AppIds @($candidates | Select-Object -ExpandProperty AppId) `
                        -SkipSigning
                } else {
                    Write-MsixLog -Level Info -Message 'AddAliases: no eligible alias candidates (all apps already aliased or filtered out).'
                }
            }
        }
    }
    # No PSF for a Chromium-based target (Chrome, Edge, Electron, CEF): its
    # sandboxed child processes refuse the injected runtime. A package that
    # already carries PSF is not affected (see _MsixGetChromiumPsfTarget).
    $chromiumPsfTarget = $null
    if ($PsfFixups -or $PsfAppOptions) {
        $chromiumPsfTarget = _MsixGetChromiumPsfTarget -PackagePath $PackagePath
    }
    if (($PsfFixups -or $PsfAppOptions) -and $chromiumPsfTarget) {
        Write-MsixLog -Level Warning -Message (_MsixFormatChromiumPsfSkip -Stage 'Recommended:InjectPsf' -Target $chromiumPsfTarget)
    }
    elseif ($PsfFixups -or $PsfAppOptions) {
        _Stage 'Recommended:InjectPsf' {
            $psfArgs = @{
                PackagePath = $current
                Fixups      = @($PsfFixups | Where-Object { $_ })     # none is an empty list, not $null
                SkipSigning = $true
            }
            if ($PsfAppOptions)         { $psfArgs['AppOptions']        = $PsfAppOptions }
            if ($PsfWorkingDirectory)   { $psfArgs['WorkingDirectory']  = $PsfWorkingDirectory }
            if ($PsfAdditionalFiles)    { $psfArgs['AdditionalFiles']   = $PsfAdditionalFiles }
            Add-MsixPsfV2 @psfArgs
        }
    }
    if ($VcRuntimeSourceFolder) {
        _Stage 'Recommended:BundleVcRuntimes' {
            Add-MsixVcRuntimeBundle -PackagePath $current -SourceFolder $VcRuntimeSourceFolder -SkipSigning
        }
    }
    if ($SplashImagePath -or $SplashAppId) {
        Write-MsixLog -Level Warning -Message '-SplashImagePath and -SplashAppId are ignored: the Package Support Framework has no splash screen.'
    }

    if ($DryRun) {
        Write-MsixLog -Level Info -Message "DryRun: would run $($stages.Count) stages."
        return [pscustomobject]@{
            PackagePath = $PackagePath
            Stages      = $stages.Name
            DryRun      = $true
        }
    }

    if ($PSCmdlet.ShouldProcess($current, "Apply $($stages.Count) auto-fix stages")) {
        foreach ($s in $stages) {
            Write-MsixLog -Level Info -Message "==> $($s.Name)"
            $null = & $s.Action
        }
    }

    # Sign once at the end
    if (-not $stages -or -not $stages.Count) {
        Write-MsixLog -Level Info -Message 'No stages selected; nothing to do.'
        return
    }
    Write-MsixLog -Level Info -Message '==> Sign'
    _MsixSignPackage -PackagePath $current -Pfx $Pfx -PfxPassword $PfxPassword

    return [pscustomobject]@{
        PackagePath = $current
        Stages      = $stages.Name
        DryRun      = $false
    }
}


function _MsixGetStagePayload {
    # The files that a stage of Invoke-MsixAutoFixFromAnalysis finds in the
    # package, without -Except. $null when the package can't be read, as in a
    # preview of a report without its package: every file then counts as there.
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [AllowNull()] [string[]]$Except
    )
    $files = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    try {
        foreach ($file in @(_MsixGetPackagePayloadPath -PackagePath $PackagePath)) { [void]$files.Add($file) }
    } catch {
        Write-MsixLog -Level Debug -Message "Cannot list the files in '$PackagePath': $($_.Exception.Message)"
        return $null
    }
    foreach ($path in $Except) {
        $key = _MsixNormalizePackagePath -Path $path
        if ($key) { [void]$files.Remove($key) }
    }
    return , $files
}

function _MsixTestStageFile {
    [OutputType([bool])]
    param(
        [AllowNull()] $Payload,
        [AllowNull()] [AllowEmptyString()] [string]$Path
    )
    $key = _MsixNormalizePackagePath -Path $Path
    return $key -and ($null -eq $Payload -or $Payload.Contains($key))
}

function _MsixRemoveBundledRuntime {
    # Removes the folders of a bundled runtime. A step of AutoFix's
    # DeduplicateBundledRuntime stage only: without the framework package that
    # the next step connects, the app has no runtime left.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'RuntimeRoot',
        Justification = 'Read by the -Mutator scriptblock, which runs in a child scope (issue #37).')]
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [Parameter(Mandatory)] [string[]]$RuntimeRoot,
        [switch]$SkipSigning
    )
    $null = _MsixMutatePackage -PackagePath $PackagePath -Operation 'strip-runtime' `
        -SkipSigning:$SkipSigning -NoChangeMessage 'No bundled runtime folders found to strip.' `
        -Mutator {
            param($workspace)
            $removed = 0
            foreach ($root in $RuntimeRoot) {
                $full = Join-Path -Path $workspace -ChildPath $root
                if (-not (Test-Path -LiteralPath $full)) { continue }
                # Through the shared removal helper, so a manifest declaration
                # that named a file in the runtime (an Extension, a COM server,
                # a LoaderSearchPathEntry on one of its folders) goes with it,
                # and an Application's own Executable stays.
                $files = @(Get-ChildItem -LiteralPath $full -Recurse -File -Force -ErrorAction SilentlyContinue |
                    ForEach-Object { $_.FullName.Substring($workspace.Length + 1) })
                $strip = _MsixRemoveWorkspaceFile -Workspace $workspace -RelativePath $files
                if ((Test-Path -LiteralPath $full) -and
                    -not @(Get-ChildItem -LiteralPath $full -Recurse -File -Force -ErrorAction SilentlyContinue).Count) {
                    [IO.Directory]::Delete($full, $true)   # only empty folders were left
                }
                if ($strip.Removed.Count -eq 0) { continue }
                $removed++
                $keptNote = ''
                if ($strip.Kept.Count) { $keptNote = " ($($strip.Kept.Count) file(s) kept: the manifest needs them)" }
                Write-MsixLog -Level Info -Message "Stripped bundled runtime: $root$keptNote"
            }
            if ($removed -eq 0) { return $null }
            @{ RuntimesStripped = $removed }
        }
}

function Invoke-MsixAutoFixFromAnalysis {
    <#
    .SYNOPSIS
        Takes the report produced by Invoke-MsixInvestigation /
        Get-MsixCompatibilityReport and translates each finding into the
        right fixer cmdlet, then runs them sequentially with one signing
        pass at the end. The connect-the-dots layer between analysis and
        remediation.

    .DESCRIPTION
        Maps Findings.Category to a concrete cmdlet:

          UninstallerArtifact                 -> Remove-MsixUninstallerArtifact
          UpdaterArtifact                      -> Remove-MsixUpdaterArtifact (skip with -IgnoreUpdaters)
          AppExecutionAlias                    -> Add-MsixAlias (only AppIds without an existing alias)
          VcRuntime                            -> Add-MsixVcRuntimeBundle (needs -VcRuntimeSourceFolder)
          VcRuntime                            -> Add-MsixPackageDependency (with -VcRuntimeAsPackageDependency)
          ManifestFix:PackagedService          -> Add-MsixService
          ManifestFix:ShellHandlerExtension    -> Add-MsixShellHandlerExtension
          ManifestFix:PackageCertificate       -> Add-MsixPackageCertificate (opt-in via -DeclarePackageCertificates)
          BundledRuntime                       -> strip + Add-MsixRuntimeDependency (opt-in via -DeduplicateBundledRuntime + framework identity)
          ManifestFix:InstalledLocationVirt..  -> Set-MsixInstalledLocationVirtualization
          PluginDirectory                      -> Set-MsixInstalledLocationVirtualization (PSF with -LegacyPluginFix)
          ManifestFix:StartupTask              -> Add-MsixStartupTask  (needs -StartupTaskAppId / -StartupTaskName)
          ManifestFix:LoaderSearchPathOverride -> Add-MsixLoaderSearchPathOverride (needs -LoaderPaths)
          FileRedirectionFixup                 -> Set-MsixInstalledLocationVirtualization when the write was denied in the
                                                  package's own folder, otherwise Add-MsixPsfV2 with the SuggestedFixups
          RegLegacyFixups                      -> Add-MsixPsfV2 with the SuggestedFixups already in the report

        Categories that always need extra inputs (VcRuntime, StartupTask,
        LoaderSearchPathOverride) are skipped with a warning unless the
        relevant -* parameter is supplied.

        No PSF for Chromium-based apps: when the Application PSF would wrap
        runs a Chromium-based executable (Chrome, Edge, Opera, Electron, CEF:
        chrome_elf.dll, msedge_elf.dll, libcef.dll, resources\app.asar, or a V8
        snapshot next to icudtl.dat, in its folder or a version subfolder),
        PluginDirectory keeps only its manifest change, and InjectPsf and the
        runtime environment wiring are skipped, each with a warning. Their
        sandboxed child processes refuse the injected PSF runtime, which slows
        or breaks the start. A package that already carries PSF is not
        affected.

        -DryRun lists the planned fixes without doing anything.

    .PARAMETER Report
        Output of Invoke-MsixInvestigation or Get-MsixCompatibilityReport.

    .PARAMETER PackagePath
        Override (default: $Report.PackagePath).

    .PARAMETER PreferManifestOverPsf
        When both a PSF and a manifest fix are suggested for the same symptom,
        pick the manifest one. Default: $true.
        Pass $false when the package must also work on Windows 10 before 2004
        (build 19041): the app then writes in its own folder through PSF
        FileRedirection instead of uap10:InstalledLocationVirtualization.

    .PARAMETER DeclarePackageCertificates
        Opt in to declaring bundled-but-undeclared .cer/.crt files via the
        windows.certificates extension (Add-MsixPackageCertificate). Off by
        default: installing a certificate into a store is a trust decision.

    .PARAMETER PackageCertificateStore
        Store for -DeclarePackageCertificates: Root, CA, TrustedPeople
        (default) or TrustedPublisher.

    .PARAMETER DeduplicateBundledRuntime
        Opt in to stripping detected bundled runtimes (JRE/.NET/Python) and
        wiring the app to a shared framework package instead. Destructive -
        requires the three RuntimeFramework* identity parameters.

    .PARAMETER RuntimeFrameworkName
        Identity Name of the framework package (New-MsixFrameworkPackage).

    .PARAMETER RuntimeFrameworkMinVersion
        Minimum framework version to depend on.

    .PARAMETER RuntimeFrameworkPublisher
        Publisher DN of the framework package.

    .PARAMETER VcRuntimeSourceFolder
        VS Redist folder; required when a VcRuntime finding is in the report.

    .PARAMETER VcRuntimeAsPackageDependency
        For VcRuntime findings, declare a VCLibs PackageDependency instead of
        bundling DLLs. Requires -VcRuntimeMinVersion.

    .PARAMETER VcRuntimeDependencyName
        Framework dependency name to declare when -VcRuntimeAsPackageDependency
        is used. Defaults to Microsoft.VCLibs.140.00.UWPDesktop.

    .PARAMETER VcRuntimeMinVersion
        Minimum framework version for -VcRuntimeAsPackageDependency.

    .PARAMETER StartupTaskAppId
        Required when a ManifestFix:StartupTask finding is in the report.

    .PARAMETER StartupTaskName
        Required when a ManifestFix:StartupTask finding is in the report.
    .PARAMETER LoaderPaths
        Required when a ManifestFix:LoaderSearchPathOverride finding is in the report.

    .PARAMETER MinConfidence
        Confidence floor (0.0–1.0). Findings whose Confidence is below
        this threshold are kept in the report but NOT auto-fixed. Default
        0.85. Drops to the legacy "every finding auto-fixes" behaviour
        when you pass 0.0. Findings emitted by analyzers that haven't
        been migrated to the evidence model yet (no EvidenceItems) are
        treated as confident — that way nothing regresses while the
        migration is incremental.

    .PARAMETER IgnoreUpdaters
        When set, omit the RemoveUpdaters stage from the plan even if the
        report contains UpdaterArtifact findings. Use to keep package
        auto-update binaries in place (e.g. for testing) without filtering
        the report by hand.

    .PARAMETER IgnorePluginDirectories
        When set, omit the PluginDirectory stage from the plan even if the
        report contains PluginDirectory findings. Useful when the operator
        has already chosen a different plugin strategy (e.g. host-side
        AppData seeding via PSADT scripts).

    .PARAMETER LegacyPluginFix
        Let the app write in its plugin folders through PSF FileRedirection
        instead of uap10:InstalledLocationVirtualization, for devices with
        Windows 10 before 2004 (build 19041). The app can then save and read
        files there, but a DLL that it saves there does not load.

    .PARAMETER AddAppIsolation
        Opt into adding AppContainer / Win32 App Isolation after the other fixes,
        with the same result as Add-MsixAppIsolation. An app that uses the
        network, says the report, also gets internetClient. PSF works in an
        isolated app too, except for its file redirection: that fix is skipped.
        A COM server or an Explorer menu needs -IsolationMode AppSilo. In
        AppContainer mode AutoFix adds none, and does not isolate an app that
        has one, unless -RemoveComServerForIsolation takes it out. Read the log:
        it says when the app was not isolated, and why. A service would run
        outside the isolation, so AutoFix does not add it.

    .PARAMETER DryRun
        Print the plan and return without mutating. The returned Plan has a
        Stage, a Reason and the Steps of each stage. New-MsixRemediationPlan
        takes it as -AppliedFixes, for a file to review and apply later.

    .PARAMETER OutputPath
        Forwarded to the underlying fixers. Signing only happens once at the end.

    .PARAMETER Pfx
        Forwarded to the underlying fixers. Signing only happens once at the end.

    .PARAMETER PfxPassword
        Forwarded to the underlying fixers. Signing only happens once at the end.

    .PARAMETER SkipSigning
        Forwarded to the underlying fixers. Signing only happens once at the end.
        (alias NoSign)
    .EXAMPLE
        $report = Invoke-MsixInvestigation -PackagePath app.msix
        Invoke-MsixAutoFixFromAnalysis -Report $report `
            -VcRuntimeSourceFolder 'C:\…\VC143.CRT' `
            -Pfx cert.pfx -PfxPassword 'P@ss'
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] $Report,
        [string]$PackagePath,
        [bool]$PreferManifestOverPsf = $true,
        [string]$VcRuntimeSourceFolder,
        [switch]$VcRuntimeAsPackageDependency,
        [string]$VcRuntimeDependencyName = 'Microsoft.VCLibs.140.00.UWPDesktop',
        [string]$VcRuntimeMinVersion,
        [string]$StartupTaskAppId,
        [string]$StartupTaskName,
        [string[]]$LoaderPaths,
        [switch]$IgnoreUpdaters,
        [switch]$IgnorePluginDirectories,
        [switch]$LegacyPluginFix,
        [switch]$IgnoreNestedPackages,
        [switch]$AddAppIsolation,
        [ValidateSet('AppContainer', 'AppSilo')]
        [string]$IsolationMode = 'AppContainer',
        [string[]]$IsolationCapabilities,
        [string]$IsolationAppId,
        [switch]$RemoveComServerForIsolation,
        # windows.certificates (issue #120): declaring a shipped .cer into a
        # store is a TRUST decision, so it is opt-in, and the store must be
        # chosen deliberately (default TrustedPeople - the least powerful of
        # the allowed stores; use Root/CA only for internal-CA chains).
        [switch]$DeclarePackageCertificates,
        [ValidateSet('Root', 'CA', 'TrustedPeople', 'TrustedPublisher')]
        [string]$PackageCertificateStore = 'TrustedPeople',
        # Bundled-runtime deduplication (issue #130): destructive (strips the
        # private runtime folder), so it needs BOTH the opt-in switch and the
        # explicit framework identity - never guessed.
        [switch]$DeduplicateBundledRuntime,
        [string]$RuntimeFrameworkName,
        [ValidatePattern('^\d+\.\d+\.\d+\.\d+$')]
        [string]$RuntimeFrameworkMinVersion,
        [string]$RuntimeFrameworkPublisher,

        # Confidence threshold below which a finding is NOT auto-fixed.
        # Findings between [MinConfidenceReport, MinConfidence) still
        # appear in the printed plan as "recommendation only".
        # Default 0.85 (high-confidence autofix only).
        [ValidateRange(0.0, 1.0)]
        [double]$MinConfidence = 0.85,
        [switch]$DryRun,
        [string]$OutputPath,
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    if (-not $PackagePath) { $PackagePath = $Report.PackagePath }
    if (-not $PackagePath) { throw 'PackagePath could not be inferred from the report.' }

    # Normalise the report's findings into the evidence-graph shape.
    # Legacy analyzers that emitted plain pscustomobjects get promoted on
    # the fly (synthetic evidence based on Severity). Same-category +
    # same-AppId findings collapse into one with combined evidence so
    # we don't repeat fixers when multiple analyzers agreed.
    $rawFindings    = @($Report.Findings)
    $mergedFindings = if ($rawFindings.Count -gt 0) {
        Merge-MsixFinding -Findings $rawFindings
    } else { @() }

    # MinConfidence gate. Three classes:
    #   - PromotedFromLegacy : always pass. These come from analyzers that
    #     pre-date the evidence model and were classified by severity only.
    #     Gating them on confidence would silently regress every existing
    #     analyzer's behaviour.
    #   - No EvidenceItems   : always pass. Defensive — shouldn't happen
    #     post-merge but never drop a finding just because it has zero
    #     evidence items.
    #   - New-shape with explicit EvidenceItems : must clear MinConfidence.
    $confidentFindings = @($mergedFindings | Where-Object {
        $items = @($_.EvidenceItems)
        ($_.PSObject.Properties.Match('PromotedFromLegacy').Count -gt 0 -and $_.PromotedFromLegacy) -or `
        ($items.Count -eq 0) -or `
        ([double]$_.Confidence -ge $MinConfidence)
    })

    # Categorise the autofixable findings into a stable plan. A stage's Steps
    # are the commands it runs, as data, so that New-MsixRemediationPlan can keep
    # them. A stage that declares files in the package has a script block that
    # returns them: which files are left ($payload) is known when it starts.
    $plan = [System.Collections.Generic.List[object]]::new()

    $byCat = @{}
    foreach ($f in @($confidentFindings)) {
        if ($f -and $f.Category) { $byCat[$f.Category] = $true }
    }

    # Why a stage cannot give the app a COM server or an Explorer menu; nothing
    # when it can. An app in a silo can have them, one in a plain AppContainer not.
    $noAppCom = if ($AddAppIsolation -and $RemoveComServerForIsolation) {
        '-RemoveComServerForIsolation takes out what this stage adds.'
    } elseif ($AddAppIsolation -and $IsolationMode -eq 'AppContainer') {
        'app isolation was requested, and Windows does not let an app in a plain AppContainer have a COM server or an Explorer menu. Use -IsolationMode AppSilo to get it.'
    }

    # PSF and Chromium-based apps (Chrome, Edge, Opera, Electron, CEF) do not
    # mix: their sandboxed child processes refuse the injected PSF runtime (a
    # captured Chrome took 50.5 s to show its window with PSF, 9.3 s without).
    # The stages that would inject PSF leave it out for such a target; a
    # package that already carries PSF is not affected. Checked once, and only
    # when a PSF stage is possible.
    $chromiumPsfTarget = $null
    if ($byCat.ContainsKey('PluginDirectory') -or $byCat.ContainsKey('BundledRuntime') -or -not $PreferManifestOverPsf -or
        ($Report.SuggestedFixups -and @($Report.SuggestedFixups).Count -gt 0)) {
        $chromiumPsfTarget = _MsixGetChromiumPsfTarget -PackagePath $PackagePath
    }

    # Stage 1 — strip uninstaller artefacts (files + registry)
    if ($byCat.ContainsKey('UninstallerArtifact') -or $byCat.ContainsKey('UninstallRegistry')) {
        $plan.Add([pscustomobject]@{
            Stage  = 'RemoveUninstallers'
            Reason = 'Findings include uninstaller-looking files and/or leftover Uninstall registry keys'
            Steps  = @(@{ Cmdlet = 'Remove-MsixUninstallerArtifact'; Args = @{} })
        })
    }

    # Stage 1b — strip auto-updater binaries and scheduled-task XMLs
    if ($byCat.ContainsKey('UpdaterArtifact') -and -not $IgnoreUpdaters) {
        $plan.Add([pscustomobject]@{
            Stage  = 'RemoveUpdaters'
            Reason = 'Findings include auto-updater binaries or scheduled-task XMLs'
            Steps  = @(@{ Cmdlet = 'Remove-MsixUpdaterArtifact'; Args = @{} })
        })
    }

    $hasStartupFix = $byCat.ContainsKey('ManifestFix:StartupTask')
    $hasLoaderFix  = $byCat.ContainsKey('ManifestFix:LoaderSearchPathOverride')

    # Stage 2 — let the app write in its own folder, with one manifest setting
    # for every reason to do so. PSF does it for older Windows builds: see
    # stages 2.5 and 4.
    $pluginDirs = @()
    if ($byCat.ContainsKey('PluginDirectory') -and -not $IgnorePluginDirectories) {
        $pluginDirs = @($Report.Findings | Where-Object Category -eq 'PluginDirectory' |
            ForEach-Object { $_.Evidence } | Where-Object { $_ } | Sort-Object -Unique)
    }
    $pluginsByPsf = $LegacyPluginFix -or -not $PreferManifestOverPsf
    $writes = @(
        if ($byCat.ContainsKey('ManifestFix:InstalledLocationVirtualization')) { 'it holds files that look writable' }
        if (@($Report.SuggestedManifestFixes | Where-Object Cmdlet -eq 'Set-MsixInstalledLocationVirtualization').Count -and
            @($Report.Findings | Where-Object { $_.Category -eq 'FileRedirectionFixup' -and $null -ne (_MsixGetOwnFolderWrite -Finding $_) }).Count) {
            'a write there was denied'
        }
        if ($pluginDirs.Count -and -not $pluginsByPsf) { "$($pluginDirs.Count) extension folder(s): $($pluginDirs -join ', ')" }
    )
    $hasOwnFolderFix = $PreferManifestOverPsf -and $writes.Count -gt 0
    if ($hasOwnFolderFix) {
        $plan.Add([pscustomobject]@{
            Stage  = 'InstalledLocationVirtualization'
            Reason = "Let the app write in its own folder ($($writes -join '; '))"
            Steps  = @(@{ Cmdlet = 'Set-MsixInstalledLocationVirtualization'; Args = @{} })
        })
    }

    # Stage 2a - packaged Windows services (desktop6 windows.service).
    # Not with -AddAppIsolation: a service runs outside the isolation.
    if ($byCat.ContainsKey('ManifestFix:PackagedService') -and $AddAppIsolation) {
        Write-MsixLog -Level Warning -Message 'Skipping AddPackagedServices: app isolation was requested, and a service runs at full trust, outside the isolation. The package would also keep runFullTrust, with which Windows lets the isolated app use the internet. If the app needs the service, run Add-MsixService first.'
    }
    elseif ($byCat.ContainsKey('ManifestFix:PackagedService')) {
        $allServiceEntries = @($Report.Findings |
            Where-Object Category -eq 'ManifestFix:PackagedService' |
            ForEach-Object { @($_.ServiceEntries) } |
            Where-Object { $_ })
        # A service whose executable did not map to a file in the package is
        # skipped with a warning; declaring it would name a missing file.
        foreach ($svc in @($allServiceEntries | Where-Object { -not $_.VfsExecutable })) {
            Write-MsixLog -Level Warning -Message "AddPackagedServices: skipping service '$($svc.Name)': Registry.dat starts it from '$($svc.Executable)', which is not in the package."
        }
        $serviceEntries = @($allServiceEntries | Where-Object { $_.CanAutoFix })
        if ($serviceEntries) {
            $capturedServiceEntries = $serviceEntries
            $plan.Add([pscustomobject]@{
                Stage  = 'AddPackagedServices'
                Reason = "Declare $($capturedServiceEntries.Count) Windows service(s) via desktop6:Service"
                Steps  = {
                    # ONE manifest mutation for every service (one repack, not
                    # one per service). A service whose executable an earlier
                    # stage removed (RemoveUpdaters takes maintenanceservice.exe,
                    # GoogleUpdate.exe, ...) is skipped: declaring it would hand
                    # MakeAppx a manifest naming a missing file.
                    $services = [System.Collections.Generic.List[object]]::new()
                    foreach ($svc in $capturedServiceEntries) {
                        if ($svc.VfsExecutable -and -not (_MsixTestStageFile -Payload $payload -Path $svc.VfsExecutable)) {
                            Write-MsixLog -Level Info -Message "AddPackagedServices: skipping service '$($svc.Name)': its executable '$($svc.VfsExecutable)' is no longer in the package (an earlier stage removed it, or its registry path does not map to the payload)."
                            continue
                        }
                        $spec = @{
                            Executable   = $svc.VfsExecutable
                            Name         = $svc.Name
                            StartupType  = $svc.StartupType
                            StartAccount = $svc.StartAccount
                        }
                        if ($svc.Dependencies) { $spec['Dependencies'] = @($svc.Dependencies) }
                        try {
                            $null = _MsixResolveServiceSpec -Spec $spec
                            $services.Add($spec)
                        } catch {
                            Write-MsixLog -Level Warning -Message "AddPackagedServices: skipping service '$($svc.Name)': $($_.Exception.Message)"
                        }
                    }
                    if ($services.Count -gt 0) {
                        @{ Cmdlet = 'Add-MsixService'; Args = @{ Services = $services.ToArray() } }
                    } else {
                        Write-MsixLog -Level Info -Message 'AddPackagedServices: no service left to declare.'
                    }
                }
            })
        }
    }

    # Stage 2b' - bundled certificates (windows.certificates, issue #120).
    # Opt-in: installing a certificate into a store is a trust decision.
    if ($byCat.ContainsKey('ManifestFix:PackageCertificate')) {
        if ($DeclarePackageCertificates) {
            $certEntries = @($Report.Findings |
                Where-Object Category -eq 'ManifestFix:PackageCertificate' |
                ForEach-Object { @($_.CertificateEntries) } |
                Where-Object { $_ -and $_.CanAutoFix })
            if ($certEntries) {
                $capturedCertEntries = $certEntries
                $capturedCertStore   = $PackageCertificateStore
                $plan.Add([pscustomobject]@{
                    Stage  = 'DeclarePackageCertificates'
                    Reason = "Declare $($capturedCertEntries.Count) bundled certificate(s) into the $capturedCertStore store via windows.certificates"
                    # All certificates in ONE manifest mutation (one repack).
                    Steps  = @(@{ Cmdlet = 'Add-MsixPackageCertificate'; Args = @{
                        CertificatePath = @($capturedCertEntries | ForEach-Object { [string]$_.RelativePath })
                        StoreName       = $capturedCertStore
                    } })
                })
            }
        } else {
            Write-MsixLog -Level Info -Message 'Bundled undeclared certificate(s) found. Pass -DeclarePackageCertificates (and optionally -PackageCertificateStore) to declare them via windows.certificates, or run Add-MsixPackageCertificate manually.'
        }
    }

    # Stage 2b'' - bundled-runtime deduplication (issue #130). Destructive:
    # strips the private runtime folder and wires the framework dependency.
    # Requires the opt-in switch AND the explicit framework identity.
    if ($byCat.ContainsKey('BundledRuntime')) {
        if ($DeduplicateBundledRuntime -and $RuntimeFrameworkName -and $RuntimeFrameworkMinVersion -and $RuntimeFrameworkPublisher) {
            $bundledRuntimes = @($Report.Findings |
                Where-Object Category -eq 'BundledRuntime' |
                ForEach-Object { @($_.RuntimeEntries) } |
                Where-Object { $_ })
            foreach ($entry in @($bundledRuntimes | Where-Object { -not $_.CanAutoFix })) {
                Write-MsixLog -Level Warning -Message "DeduplicateBundledRuntime: leaving the $($entry.Kind) runtime in '$($entry.RuntimeRoot)' as it is: $($entry.Blocker)"
            }
            $runtimeEntries = @($bundledRuntimes | Where-Object { $_.CanAutoFix })
            if ($runtimeEntries) {
                $kind = @($runtimeEntries | Select-Object -First 1).Kind
                $runtimePreset = 'None'
                if ($kind -in 'Java', 'DotNet') { $runtimePreset = $kind }
                if ($chromiumPsfTarget -and $runtimePreset -ne 'None') {
                    # The JAVA_HOME / DOTNET_ROOT wiring is a PSF fixup:
                    # declare the dependency alone.
                    Write-MsixLog -Level Warning -Message (_MsixFormatChromiumPsfSkip -Stage 'DeduplicateBundledRuntime' -Target $chromiumPsfTarget)
                    $runtimePreset = 'None'
                }
                $plan.Add([pscustomobject]@{
                    Stage  = 'DeduplicateBundledRuntime'
                    Reason = "Strip $($runtimeEntries.Count) bundled runtime(s) and depend on framework $RuntimeFrameworkName >= $RuntimeFrameworkMinVersion"
                    Steps  = @(
                        @{ Cmdlet = '_MsixRemoveBundledRuntime'; Args = @{ RuntimeRoot = @($runtimeEntries | ForEach-Object { $_.RuntimeRoot }) } }
                        # The framework dependency, and the variable that points to it.
                        @{ Cmdlet = 'Add-MsixRuntimeDependency'; Args = @{
                            FrameworkName       = $RuntimeFrameworkName
                            FrameworkMinVersion = $RuntimeFrameworkMinVersion
                            FrameworkPublisher  = $RuntimeFrameworkPublisher
                            Runtime             = $runtimePreset
                        } }
                    )
                })
            }
        } else {
            Write-MsixLog -Level Info -Message 'Bundled runtime(s) detected. To deduplicate automatically, pass -DeduplicateBundledRuntime with -RuntimeFrameworkName/-RuntimeFrameworkMinVersion/-RuntimeFrameworkPublisher (build the framework first with New-MsixFrameworkPackage).'
        }
    }
    # Stage 2.5 — plugin/theme/extension directories on older Windows builds:
    # PSF FileRedirection per folder instead of stage 2.
    if ($pluginDirs.Count -and $pluginsByPsf) {
        if ($AddAppIsolation) {
            Write-MsixLog -Level Info -Message 'Skipping PluginDirectory: app isolation was requested, and the file redirection of PSF does not load in an AppContainer. The manifest setting works there: leave out -LegacyPluginFix and -PreferManifestOverPsf $false.'
        } elseif ($chromiumPsfTarget) {
            Write-MsixLog -Level Warning -Message (_MsixFormatChromiumPsfSkip -Stage 'PluginDirectory' -Target $chromiumPsfTarget)
        } else {
            $plan.Add([pscustomobject]@{
                Stage  = 'PluginDirectory'
                Reason = "PSF FileRedirection for $($pluginDirs.Count) extension folder(s): $($pluginDirs -join ', ')"
                Steps  = @(@{ Cmdlet = 'Add-MsixPsfV2'; Args = @{
                    Fixups = @(foreach ($d in $pluginDirs) {
                        # Normalise '\' to '/' for the PSF base path; '.*' covers
                        # everything underneath since plugin payloads vary.
                        New-MsixPsfFileRedirectionConfig -Base ($d -replace '\\','/') -Patterns '.*'
                    })
                } })
            })
        }
    }
    if ($hasStartupFix) {
        if ($StartupTaskAppId -and $StartupTaskName) {
            $plan.Add([pscustomobject]@{
                Stage  = 'StartupTask'
                Reason = 'Replace HKLM\Run autostart with windows.startupTask'
                Steps  = @(@{ Cmdlet = 'Add-MsixStartupTask'; Args = @{
                    AppId       = $StartupTaskAppId
                    TaskId      = "$StartupTaskAppId-AutoStart"
                    DisplayName = $StartupTaskName
                    Enabled     = $true
                } })
            })
        } else {
            Write-MsixLog -Level Warning -Message 'Skipping StartupTask: -StartupTaskAppId and -StartupTaskName are required.'
        }
    }
    if ($hasLoaderFix) {
        if ($LoaderPaths) {
            $plan.Add([pscustomobject]@{
                Stage  = 'LoaderSearchPathOverride'
                Reason = 'Replace DLL load failures with manifest declaration'
                Steps  = @(@{ Cmdlet = 'Add-MsixLoaderSearchPathOverride'; Args = @{ Paths = $LoaderPaths } })
            })
        } else {
            Write-MsixLog -Level Warning -Message 'Skipping LoaderSearchPathOverride: -LoaderPaths is required.'
        }
    }

    # Stage 2b — remove desktop shortcuts
    if ($byCat.ContainsKey('DesktopShortcuts')) {
        $plan.Add([pscustomobject]@{
            Stage  = 'RemoveDesktopShortcuts'
            Reason = 'Package ships .lnk files under VFS desktop folders'
            Steps  = @(@{ Cmdlet = 'Remove-MsixDesktopShortcut'; Args = @{} })
        })
    }

    # Stage 2c — register fonts via uap4:SharedFonts
    if ($byCat.ContainsKey('ManifestFix:SharedFonts')) {
        $plan.Add([pscustomobject]@{
            Stage  = 'AddFontExtension'
            Reason = 'Package ships font files not registered via uap4:SharedFonts'
            Steps  = {
                # What Get-MsixFontCandidate finds, without unpacking the package.
                $fontPaths = @($payload | Where-Object { $_ -match '\.(ttf|otf|ttc)$' } | Sort-Object | ForEach-Object { $_.Replace('\', '/') })
                if ($fontPaths) { @{ Cmdlet = 'Add-MsixFontExtension'; Args = @{ FontPaths = $fontPaths } } }
            }
        })
    }

    # Stage 2d — add capability hints
    $capHintFindings = @($Report.Findings | Where-Object Category -eq 'CapabilityHints')
    if ($capHintFindings) {
        $capHintNames = @($capHintFindings.Evidence -split ',\s*' | Where-Object { $_ } | Sort-Object -Unique)
        if ($capHintNames) {
            $plan.Add([pscustomobject]@{
                Stage  = 'AddCapabilityHints'
                Reason = "PE-import hints suggest capabilities: $($capHintNames -join ', ')"
                Steps  = @(@{ Cmdlet = 'Add-MsixCapability'; Args = @{ Names = $capHintNames } })
            })
        }
    }

    # Stage 2e — plain command-based shell verbs (HKCR\*\shell\<verb>\command)
    # These verbs have no CLSID, so desktop9:fileExplorerClassicContextMenuHandler
    # cannot be applied directly. The correct fix is to wrap the command as a COM
    # surrogate server (IContextMenu), register it via Add-MsixLegacyContextMenu, and
    # update the CLSID references in Registry.dat — a manual operation.
    # ExplorerCommandHandler verbs (which DO have a CLSID) are already classified as
    # ShellExt during detection and handled by stage 2g below.
    if ($byCat.ContainsKey('ShellVerb')) {
        $shellVerbFinding = @($Report.Findings | Where-Object Category -eq 'ShellVerb') | Select-Object -First 1
        $verbNames = ($shellVerbFinding.ShellEntries | ForEach-Object { $_.VerbName } | Where-Object { $_ }) -join ', '
        Write-MsixLog -Level Info -Message "ShellVerb: $($shellVerbFinding.ShellEntries.Count) plain command shell verb(s) detected ($verbNames). Cannot be auto-fixed — desktop9:fileExplorerClassicContextMenuHandler requires a COM CLSID. Convert to a COM surrogate server and use Add-MsixLegacyContextMenu."
    }

    # Stage 2f.5 — merge nested (sparse) shell-extension packages
    # Sparse inner .msix packages cannot be activated post-install: the COM
    # surrogate host can't traverse the inner zip. The fix is to lift their
    # manifest declarations + payload into the outer package BEFORE the
    # ShellExt / AddLegacyContextMenu stage so any downstream detection sees
    # the merged declarations.
    if ($byCat.ContainsKey('NestedPackage') -and -not $IgnoreNestedPackages) {
        $nestedPaths = @(foreach ($n in @($Report.Findings | Where-Object Category -eq 'NestedPackage')) {
            if (-not $n.NestedPackages) {
                # A hand-made report: Evidence is the path of the one nested package.
                $n.Evidence
                continue
            }
            foreach ($candidate in @($n.NestedPackages)) {
                if ($candidate.CanMerge) { $candidate.Path }
                else { Write-MsixLog -Level Warning -Message "Nested package '$($candidate.Path)' has no shell extension to merge; deploy it separately." }
            }
        })
        if ($nestedPaths -and $noAppCom) {
            Write-MsixLog -Level Warning -Message "Skipping ImportSparseShellExtension: $noAppCom"
        }
        elseif ($nestedPaths) {
            $plan.Add([pscustomobject]@{
                Stage  = 'ImportSparseShellExtension'
                Reason = "Merge nested package(s) '$($nestedPaths -join "', '")' into outer manifest"
                Steps  = @(foreach ($nestedPath in $nestedPaths) {
                    @{ Cmdlet = 'Import-MsixSparseShellExtension'; Args = @{ NestedPackagePath = $nestedPath } }
                })
            })
        }
    }

    # Stage 2g — COM shellex context menu via desktop4 + desktop5 (field-verified pattern)
    if ($byCat.ContainsKey('ShellExt') -and -not $noAppCom) {
        $shellExtFinding = @($Report.Findings | Where-Object Category -eq 'ShellExt') | Select-Object -First 1
        $autoFixable     = @($shellExtFinding.ShellEntries | Where-Object { $_.Clsid -and $_.VfsDllPath })
        # A handler whose DLL Registry.dat names but the package does not carry
        # is skipped with a warning; declaring it would name a missing file.
        foreach ($entry in @($shellExtFinding.ShellEntries | Where-Object { $_ -and $_.Clsid -and $_.DllPath -and -not $_.VfsDllPath })) {
            Write-MsixLog -Level Warning -Message "AddLegacyContextMenu: skipping the '$($entry.HandlerName)' handler on '$($entry.Target)': Registry.dat names its DLL '$($entry.DllPath)', which is not in the package."
        }
        if ($autoFixable) {
            $capturedShellEntries = $autoFixable   # capture for closure
            $plan.Add([pscustomobject]@{
                Stage  = 'AddLegacyContextMenu'
                Reason = "Register $($capturedShellEntries.Count) shellex COM handler(s) via desktop4/desktop5"
                Steps  = {
                    # Never declare a DLL an earlier stage removed.
                    foreach ($entry in $capturedShellEntries) {
                        if (-not (_MsixTestStageFile -Payload $payload -Path $entry.VfsDllPath)) {
                            Write-MsixLog -Level Warning -Message "AddLegacyContextMenu: skipping the '$($entry.HandlerName)' handler on '$($entry.Target)': its DLL '$($entry.VfsDllPath)' is no longer in the package."
                            continue
                        }
                        @{ Cmdlet = 'Add-MsixLegacyContextMenu'; Args = @{
                            ShellExtDll = $entry.VfsDllPath
                            Clsid       = $entry.Clsid
                            DisplayName = $entry.HandlerName
                            FileTypes   = @($entry.Target)
                        } }
                    }
                }
            })

            # Stage 2g.b — strip the OLD shellex/shell registry entries from
            # Registry.dat now that the modern manifest declaration handles
            # them. Without this, the package's HKCR\<target>\shellex\... and
            # HKCR\<target>\shell\... entries persist and the OS registers the
            # handler TWICE — surfacing as duplicate items in File Explorer's
            # right-click menu (issue #28).
            $plan.Add([pscustomobject]@{
                Stage  = 'StripLegacyShellRegistry'
                Reason = "Remove old Registry.dat shell/shellex entries for $($capturedShellEntries.Count) handler(s) so they don't double-register alongside the new desktop4 declaration"
                Steps  = @(@{ Cmdlet = 'Remove-MsixShellRegistryArtifact'; Args = @{
                    Entries = @($capturedShellEntries | ForEach-Object { @{ Target = $_.Target; HandlerName = $_.HandlerName; Clsid = $_.Clsid } })
                } })
            })
        } else {
            Write-MsixLog -Level Info -Message "ShellExt: CLSID/VFS DLL path could not be resolved (the bundled DLL may not be Authenticode-stamped with the CLSID, or the package omits the COM class registration). Call Add-MsixLegacyContextMenu manually with the CLSID and -ShellExtDll path."
        }
    }
    elseif ($byCat.ContainsKey('ShellExt')) {
        Write-MsixLog -Level Warning -Message "Skipping AddLegacyContextMenu: $noAppCom"
    }

    # Stage 2g.5 - preview/property/thumbnail shell handlers.
    if ($byCat.ContainsKey('ManifestFix:ShellHandlerExtension') -and -not $noAppCom) {
        $handlerFindings = @($Report.Findings | Where-Object Category -eq 'ManifestFix:ShellHandlerExtension')
        # Handlers whose DLL is not in the package are skipped with a warning;
        # declaring them would name a missing file.
        foreach ($entry in @($handlerFindings | ForEach-Object { @($_.UnresolvedShellHandlerEntries) } | Where-Object { $_ })) {
            $where = "Registry.dat registers no DLL for its CLSID $($entry.Clsid)"
            if ($entry.DllPath) { $where = "Registry.dat names its DLL '$($entry.DllPath)', which is not in the package" }
            Write-MsixLog -Level Warning -Message "AddShellHandlerExtensions: skipping the $($entry.Kind) handler for '$($entry.FileType)': $where."
        }
        $handlerEntries = @($handlerFindings |
            ForEach-Object { @($_.ShellHandlerEntries) } |
            Where-Object { $_ -and $_.CanAutoFix })
        if ($handlerEntries) {
            $capturedHandlerEntries = $handlerEntries
            $plan.Add([pscustomobject]@{
                Stage  = 'AddShellHandlerExtensions'
                Reason = "Declare $($capturedHandlerEntries.Count) preview/property/thumbnail handler(s)"
                Steps  = {
                    # ONE manifest mutation for every handler. One call per
                    # entry unpacked and repacked the whole package per file
                    # type: K-Lite Codec Pack's 83 thumbnail/property handlers
                    # (~30 s per repack of its 40 MB package) ran past 40
                    # minutes. The manifest is the one the per-entry calls
                    # produced: same FTA names, same elements. An entry the
                    # cmdlet would reject, or whose DLL an earlier stage
                    # removed, is skipped with a warning instead of failing
                    # every other handler with it.
                    $handlers = [System.Collections.Generic.List[object]]::new()
                    foreach ($entry in $capturedHandlerEntries) {
                        if (-not (_MsixTestStageFile -Payload $payload -Path $entry.VfsDllPath)) {
                            Write-MsixLog -Level Warning -Message "AddShellHandlerExtensions: skipping the $($entry.Kind) handler for '$($entry.FileType)': its DLL '$($entry.VfsDllPath)' is no longer in the package."
                            continue
                        }
                        $spec = @{
                            Kind      = $entry.Kind
                            Clsid     = $entry.Clsid
                            Dll       = $entry.VfsDllPath
                            FileTypes = @($entry.FileType)
                            FtaName   = $entry.FtaName
                        }
                        try {
                            $null = _MsixResolveShellHandlerSpec -Spec $spec
                            $handlers.Add($spec)
                        } catch {
                            Write-MsixLog -Level Warning -Message "AddShellHandlerExtensions: skipping the $($entry.Kind) handler for '$($entry.FileType)': $($_.Exception.Message)"
                        }
                    }
                    if ($handlers.Count -gt 0) {
                        @{ Cmdlet = 'Add-MsixShellHandlerExtension'; Args = @{ Handlers = $handlers.ToArray() } }
                    }
                }
            })
        }
    }
    elseif ($byCat.ContainsKey('ManifestFix:ShellHandlerExtension')) {
        Write-MsixLog -Level Warning -Message "Skipping AddShellHandlerExtensions: $noAppCom"
    }

    # Stage 2h — COM InProcessServer declaration (com:Extension, windows.comServer)
    if ($byCat.ContainsKey('ComServer') -and -not $noAppCom) {
        $comFinding = @($Report.Findings | Where-Object Category -eq 'ComServer') | Select-Object -First 1
        # Entries that have a VFS DLL path (package-bundled, auto-fixable)
        # and are not already handled by the ShellExt stage (SurrogateServer)
        $shellExtClsids = @()
        if ($byCat.ContainsKey('ShellExt')) {
            $seF = @($Report.Findings | Where-Object Category -eq 'ShellExt') | Select-Object -First 1
            $shellExtClsids = @($seF.ShellEntries.Clsid | Where-Object { $_ })
        }
        $autoComServers = @($comFinding.ComEntries | Where-Object {
            $_.VfsDllPath -and $_.Clsid -notin $shellExtClsids
        })
        if ($autoComServers) {
            $capturedComServers = $autoComServers
            $plan.Add([pscustomobject]@{
                Stage  = 'AddComServer'
                Reason = "Declare $($capturedComServers.Count) bundled COM InProcessServer(s) in the manifest"
                Steps  = {
                    # Never declare a DLL an earlier stage removed.
                    $serverSpecs = @(foreach ($server in $capturedComServers) {
                        if (-not (_MsixTestStageFile -Payload $payload -Path $server.VfsDllPath)) {
                            Write-MsixLog -Level Warning -Message "AddComServer: skipping COM class $($server.Clsid): its DLL '$($server.VfsDllPath)' is no longer in the package."
                            continue
                        }
                        if ($server.VfsDllPath -notmatch '\.dll\s*$') {
                            Write-MsixLog -Level Warning -Message "AddComServer: skipping COM class $($server.Clsid): the manifest accepts only a .dll as its server, not '$($server.VfsDllPath)'."
                            continue
                        }
                        @{ Clsid = $server.Clsid; VfsDllPath = $server.VfsDllPath; ThreadingModel = $server.ThreadingModel }
                    })
                    if ($serverSpecs.Count -gt 0) {
                        @{ Cmdlet = 'Add-MsixComServerExtension'; Args = @{ Servers = $serverSpecs } }
                    }
                }
            })
        } else {
            Write-MsixLog -Level Info -Message "ComServer: no auto-fixable InProc servers (none of the detected CLSIDs resolved to a VFS-bundled DLL)."
        }
    }
    elseif ($byCat.ContainsKey('ComServer')) {
        # This stage declares them on package level, where they are possible with
        # an AppContainer too. But then runFullTrust has to stay.
        $why = if ($RemoveComServerForIsolation) { $noAppCom } else { 'app isolation was requested, and with a COM server the package keeps runFullTrust, with which Windows lets the isolated app use the internet. If the app needs the declaration, run Add-MsixComServerExtension first, or use -IsolationMode AppSilo.' }
        Write-MsixLog -Level Info -Message "Skipping AddComServer: $why"
    }

    # Stage 2i — AppExecutionAlias suggestions
    # Get-MsixAliasCandidate emits one AppExecutionAlias finding per top-level
    # user-facing exe that lacks an alias. Auto-fix: register the alias for the
    # AppIds carried on those findings.
    if ($byCat.ContainsKey('AppExecutionAlias')) {
        $aliasFindings = @($Report.Findings | Where-Object Category -eq 'AppExecutionAlias')
        $aliasAppIds   = @($aliasFindings | ForEach-Object { $_.AppId } | Where-Object { $_ } | Sort-Object -Unique)
        if ($aliasAppIds) {
            $capturedAliasIds = $aliasAppIds
            $plan.Add([pscustomobject]@{
                Stage  = 'AddAliases'
                Reason = "Register AppExecutionAlias for $($capturedAliasIds.Count) app(s): $($capturedAliasIds -join ', ')"
                Steps  = @(@{ Cmdlet = 'Add-MsixAlias'; Args = @{ AppIds = $capturedAliasIds } })
            })
        }
    }

    # Stage 3 — VC runtime bundle
    if ($byCat.ContainsKey('VcRuntime')) {
        if ($VcRuntimeAsPackageDependency) {
            if ($VcRuntimeMinVersion) {
                $capturedDependencyName = $VcRuntimeDependencyName
                $capturedDependencyMinVersion = $VcRuntimeMinVersion
                $plan.Add([pscustomobject]@{
                    Stage  = 'AddVcRuntimePackageDependency'
                    Reason = "Declare framework dependency $capturedDependencyName >= $capturedDependencyMinVersion"
                    Steps  = @(@{ Cmdlet = 'Add-MsixPackageDependency'; Args = @{
                        Name       = $capturedDependencyName
                        MinVersion = $capturedDependencyMinVersion
                    } })
                })
            } else {
                Write-MsixLog -Level Warning -Message 'Skipping VcRuntime PackageDependency: -VcRuntimeMinVersion is required.'
            }
        }
        elseif ($VcRuntimeSourceFolder) {
            $plan.Add([pscustomobject]@{
                Stage  = 'BundleVcRuntimes'
                Reason = 'Package references VC runtime DLLs that are not bundled'
                Steps  = @(@{ Cmdlet = 'Add-MsixVcRuntimeBundle'; Args = @{ SourceFolder = $VcRuntimeSourceFolder } })
            })
        } else {
            Write-MsixLog -Level Warning -Message 'Skipping VcRuntime bundle: -VcRuntimeSourceFolder is required.'
        }
    }

    # Stage 4 — PSF fixups (only those NOT already covered by stage 2)
    # Stage 2 lets the app write in its own folder only. A folder outside the
    # package still needs its rule.
    $outside = @($Report.Findings | Where-Object { $_.Category -eq 'FileRedirectionFixup' -and $null -eq (_MsixGetOwnFolderWrite -Finding $_) } |
        ForEach-Object { _MsixGetNamedBase -Recommendation $_.Recommendation })
    $kept = @($Report.SuggestedFixups | Where-Object {
        $_ -and -not ($hasOwnFolderFix -and $_.dll -in 'FileRedirectionFixup.dll', 'MFRFixup.dll' -and
            -not @($_.config.redirectedPaths.packageRelative | Where-Object { $_ -and $_.base -in $outside }).Count)
    })
    if (-not $PreferManifestOverPsf) {
        # The report suggests no PSF for files that only look writable.
        $kept += @($Report.Findings | Where-Object Category -eq 'ManifestFix:InstalledLocationVirtualization' |
            ForEach-Object { _MsixGetOwnFolderWrite -Finding $_ } | Sort-Object -Unique |
            ForEach-Object { New-MsixPsfFileRedirectionConfig -Base $_ -Patterns '.*' })
    }
    if ($AddAppIsolation -and @($kept.dll) -match $script:IsolationPsfRedirection) {
        Write-MsixLog -Level Warning -Message 'Skipping the file redirection of PSF: app isolation was requested, and that fixup does not load in an AppContainer. For files in the app''s own folder, Set-MsixInstalledLocationVirtualization works there.'
        $kept = @($kept | Where-Object { $_.dll -notmatch $script:IsolationPsfRedirection })
    }
    if ($kept.Count -gt 0) {
        if ($chromiumPsfTarget) {
            Write-MsixLog -Level Warning -Message (_MsixFormatChromiumPsfSkip -Stage 'InjectPsf' -Target $chromiumPsfTarget)
        } else {
            $plan.Add([pscustomobject]@{
                Stage  = 'InjectPsf'
                Reason = "Apply $($kept.Count) PSF fixup(s) from analysis"
                Steps  = @(@{ Cmdlet = 'Add-MsixPsfV2'; Args = @{ Fixups = $kept } })
            })
        }
    }

    # PSF's fixups need the VC++ runtime as well, so it is bundled after the
    # stages that add PSF, and also when only PSF needs it.
    if ($VcRuntimeSourceFolder -and -not $VcRuntimeAsPackageDependency) {
        $bundle = @($plan | Where-Object Stage -eq 'BundleVcRuntimes') | Select-Object -First 1
        if ($bundle) {
            [void]$plan.Remove($bundle)
            $plan.Add($bundle)
        } elseif (@($plan | Where-Object { $_.Steps -isnot [scriptblock] } | ForEach-Object { $_.Steps } |
                Where-Object { $_.Cmdlet -eq 'Add-MsixPsfV2' -or ($_.Cmdlet -eq 'Add-MsixRuntimeDependency' -and $_.Args['Runtime'] -ne 'None') })) {
            $plan.Add([pscustomobject]@{
                Stage  = 'BundleVcRuntimes'
                Reason = 'The PSF fixups need the VC runtime'
                Steps  = @(@{ Cmdlet = 'Add-MsixVcRuntimeBundle'; Args = @{ SourceFolder = $VcRuntimeSourceFolder } })
            })
        }
    }

    # Last: app isolation looks at everything that is in the package by then.
    if ($AddAppIsolation) {
        # What the app has that is not possible in a plain AppContainer. Look now:
        # Add-MsixAppIsolation would only say so after the other stages have run.
        $obstacles = @(if ($IsolationMode -eq 'AppContainer') {
            if (Test-Path -LiteralPath $PackagePath) {
                (Get-MsixManifest -Path $PackagePath).SelectNodes("//*[local-name()='Application']") |
                    Where-Object { (-not $IsolationAppId -or $_.GetAttribute('Id') -eq $IsolationAppId) -and (_MsixTestWin32Application -Application $_) } |
                    ForEach-Object { _MsixGetAppContainerObstacle -Application $_ } | Sort-Object -Unique
            } elseif ($byCat.ContainsKey('IsolationBlockedByComServer')) { 'windows.comServer' }
        })
        if ($RemoveComServerForIsolation) { $obstacles = @($obstacles -notmatch '^windows\.(com|fileExplorer|toast)') }
        if ($obstacles) {
            $remove = if ($obstacles -contains 'windows.comServer') { ', or -RemoveComServerForIsolation to take out the COM server and the Explorer menu that needs it' }
            Write-MsixLog -Level Warning -Message "Skipping AddAppIsolation: Windows does not let an app in a plain AppContainer have $($obstacles -join ', '). Use -IsolationMode AppSilo to keep it$remove."
        } else {
            $isoArgs = @{
                Mode            = $IsolationMode
                RemoveComServer = [bool]$RemoveComServerForIsolation
            }
            if ($PSBoundParameters.ContainsKey('IsolationCapabilities')) { $isoArgs['Capabilities'] = $IsolationCapabilities }
            if ($IsolationAppId) { $isoArgs['AppId'] = $IsolationAppId }
            $plan.Add([pscustomobject]@{
                Stage  = 'AddAppIsolation'
                Reason = "Apply Add-MsixAppIsolation ($IsolationMode)"
                Steps  = @(@{ Cmdlet = 'Add-MsixAppIsolation'; Args = $isoArgs })
            })
        }
    }

    if (-not $plan -or -not $plan.Count) {
        Write-MsixLog -Level Info -Message 'Nothing actionable in the report. Either no findings or all need manual parameters.'
        if ($OutputPath -and -not $DryRun) {
            _MsixCopyUnchangedPackage -PackagePath $PackagePath -OutputPath $OutputPath -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword
            $PackagePath = $OutputPath
        }
        return [pscustomobject]@{
            PackagePath = $PackagePath
            Plan        = @()
            DryRun      = [bool]$DryRun
        }
    }

    # Emit the plan
    Write-MsixLog -Level Info -Message '─── AutoFix plan ───'
    foreach ($p in $plan) {
        Write-MsixLog -Level Info -Message "  $($p.Stage)  ($($p.Reason))"
    }

    if ($DryRun) {
        # Without the files that the removing stages will take.
        $gone = @(
            if (@($plan | Where-Object Stage -eq 'RemoveUninstallers')) { @($Report.Findings | Where-Object Category -eq 'UninstallerArtifact').Evidence }
            if (@($plan | Where-Object Stage -eq 'RemoveUpdaters'))     { @($Report.Findings | Where-Object Category -eq 'UpdaterArtifact').Evidence }
        )
        $payload = _MsixGetStagePayload -PackagePath $PackagePath -Except $gone
        foreach ($p in $plan) {
            if ($p.Steps -is [scriptblock]) { $p.Steps = @(& $p.Steps) }
        }
        return [pscustomobject]@{
            PackagePath = $PackagePath
            Plan        = $plan
            DryRun      = $true
        }
    }

    # Stage execution — write to OutputPath if asked, otherwise overwrite in-place
    $current = $PackagePath
    if ($OutputPath -and ($OutputPath -ne $PackagePath)) {
        Copy-Item -LiteralPath $PackagePath -Destination $OutputPath -Force
        $current = $OutputPath
    }

    foreach ($p in $plan) {
        Write-MsixLog -Level Info -Message "==> $($p.Stage)"
        if ($p.Steps -is [scriptblock]) {
            $payload = _MsixGetStagePayload -PackagePath $current
            $p.Steps = @(& $p.Steps)
        }
        foreach ($step in $p.Steps) {
            $stepArgs = $step.Args
            $null = & $step.Cmdlet -PackagePath $current @stepArgs -SkipSigning
        }
    }

    if (-not $SkipSigning) {
        Write-MsixLog -Level Info -Message '==> Sign'
        _MsixSignPackage -PackagePath $current -Pfx $Pfx -PfxPassword $PfxPassword
    } else {
        Write-MsixLog -Level Info -Message 'NoSign requested; package left unsigned.'
    }

    return [pscustomobject]@{
        PackagePath = $current
        Plan        = $plan
        DryRun      = $false
    }
}
#endregion
