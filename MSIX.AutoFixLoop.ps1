# =============================================================================
# Multi-pass remediation pipeline — Invoke-MsixAutoFixLoop
# -----------------------------------------------------------------------------
# Automates the "fix → re-analyse → next fix" cycle. Many MSIX issues are
# chained: fix working dir → reveals DLL issue → fix DLL → reveals updater.
# The module already ships every building block; this stitches them into a
# controlled loop:
#
#   Pass N:
#     1. Get-MsixCompatibilityReport (static + optional trace).
#     2. Invoke-MsixAutoFixFromAnalysis -DryRun to produce a plan.
#     3. Stop if the plan is empty (NoNewFixes).
#     4. Apply the plan (no sign yet).
#     5. If -CaptureTrace: install the changed package, trace it with
#        Invoke-MsixProcMonCapture, remove it again, and compare the failures of
#        its programs via Compare-MsixTrace; stop if Introduced==0 (NoRegressions).
#     6. Loop.
#
#   After all passes: sign exactly once.
#
# Per-pass artefacts (report.json, plan.json, optional trace.pml, trace-delta.json)
# are written under $env:TEMP\msix-autofix-loop-<guid>\ so operators can
# post-mortem any pass.
# =============================================================================


function _MsixTraceChangedPackage {
    # A Process Monitor trace of the app in this package: installs a signed copy
    # for the current user, starts the app, and removes the package again.
    #
    # Not when the app is installed already. Windows would start that version,
    # and removing it would delete the data of whoever uses it.
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [Parameter(Mandatory)] [string]$OutputPml,
        [Parameter(Mandatory)] [int]$DurationSeconds,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )
    [xml]$manifest = Get-MsixManifest -Path $PackagePath
    $identity = $manifest.Package.Identity
    if (-not $identity) { throw "Cannot resolve package identity from '$PackagePath'." }
    $firstApp = @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ }) | Select-Object -First 1
    if (-not $firstApp) { throw "Cannot resolve an Application Id from '$PackagePath'." }
    $familyName = '{0}_{1}' -f $identity.Name, (Get-MsixPublisherId -Publisher $identity.Publisher)

    $find = { Get-AppxPackage -Name $identity.Name -ErrorAction Stop | Where-Object { $_.PackageFamilyName -eq $familyName } }
    if (& $find) { throw "'$familyName' is installed on this PC already, so the changed package can't be. Use a PC without it, or remove it first." }

    $copy = [IO.Path]::ChangeExtension($OutputPml, '.msix')
    try {
        Copy-Item -LiteralPath $PackagePath -Destination $copy -Force -ErrorAction Stop
        _MsixSignPackage -PackagePath $copy -Pfx $Pfx -PfxPassword $PfxPassword
        Add-AppxPackage -Path $copy -ErrorAction Stop
        $null = Invoke-MsixProcMonCapture -PackageFamilyName $familyName -AppId $firstApp.GetAttribute('Id') `
            -OutputPml $OutputPml -DurationSeconds $DurationSeconds
    } finally {
        try {
            & $find | Remove-AppxPackage -ErrorAction Stop
        } catch {
            Write-MsixLog -Level Warning -Message "'$familyName' of this pass is still installed on this PC. Remove it: $($_.Exception.Message)"
        }
        if (Test-Path -LiteralPath $copy) { Remove-Item -LiteralPath $copy -Force }
    }
}


function Invoke-MsixAutoFixLoop {
    <#
    .SYNOPSIS
        Runs repeated static-analysis + auto-fix passes until the package is
        stable or the maximum pass count is reached.

    .DESCRIPTION
        Each pass runs Get-MsixCompatibilityReport against the current package
        state, plans the next round of fixes via Invoke-MsixAutoFixFromAnalysis,
        and applies them (unsigned). The loop continues until:

          NoNewFixes    — the planner has nothing left to do, or only stages
                          it already applied in an earlier pass (stable).
          NoRegressions — Compare-MsixTrace shows no newly-introduced failures
                          (only with -CaptureTrace; requires Procmon to be
                          available via Initialize-MsixToolchain).

        Both stop conditions can be combined in -StopOn. The package is signed
        exactly once at the end of the last pass (unless -SkipSigning is set).

        Per-pass artefacts (report.json, plan.json, trace.pml, delta.json) are
        kept under:
            $env:TEMP\msix-autofix-loop-<runId>\pass-N\

        so operators can post-mortem any pass without losing intermediate state.

        -WhatIf / -DryRun performs only the first pass's plan and exits without
        writing anything.

    .PARAMETER PackagePath
        The .msix to act on. A preview (-DryRun or -WhatIf) analyses this file,
        also when -OutputPath is given: nothing is written there.

    .PARAMETER MaxPasses
        Hard cap on pass count (default 5). Prevents runaway loops.

    .PARAMETER StopOn
        One or more stop conditions:
          NoNewFixes    — stop when the planner has nothing new to apply.
          NoRegressions — stop when Compare-MsixTrace detects no introduced
                          failures relative to the previous pass. A trace in
                          which the app did not run does not count.
        Default: NoNewFixes. The loop always ends when there is nothing new to
        apply, because the package does not change any more.

    .PARAMETER MinConfidence
        Confidence floor forwarded to Invoke-MsixAutoFixFromAnalysis (default 0.85).

    .PARAMETER CaptureTrace
        After each pass, install the changed package on THIS PC, start the app,
        record its failures with Process Monitor and remove the package again.
        For -StopOn NoRegressions, which compares the failures of the package's
        own programs with those of the pass before; without it this switch does
        nothing.

        Use a test PC, in a PowerShell that runs as administrator (Process
        Monitor loads a driver). The PC must trust the signing certificate, so
        -SkipSigning is not possible. A pass has no trace, and a warning says
        why, when the package can't be installed or the app is on the PC
        already.

    .PARAMETER TraceDurationSeconds
        How long to capture the ProcMon trace per pass (default 30 seconds).
        The app has to start within this time.

    .PARAMETER TraceLogPath
        Path to an existing TraceFixup .log/.txt to feed into each pass's
        compatibility report instead of running a live capture. Incompatible
        with -CaptureTrace.

    .PARAMETER OutputPath
        Write the final fixed package here. Defaults to overwriting PackagePath.

    .PARAMETER DryRun
        Run only the first pass planner and print the plan; do not write.

    .PARAMETER SkipSigning
        Signing controls for the final sign-once call.

    # --- Auto-fix pass-through parameters (forwarded each pass) ---

    .PARAMETER NoSign
        Signing controls for the final sign-once call.

    # --- Auto-fix pass-through parameters (forwarded each pass) ---

    .PARAMETER Pfx
        Certificate file (.pfx) for the final sign-once call. Without it the
        package is signed with a certificate from the certificate store.

    # --- Auto-fix pass-through parameters (forwarded each pass) ---

    .PARAMETER PfxPassword
        Signing controls for the final sign-once call.

    # --- Auto-fix pass-through parameters (forwarded each pass) ---
    .PARAMETER VcRuntimeSourceFolder
        Forwarded to Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER StartupTaskAppId
        Forwarded to Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER StartupTaskName
        Forwarded to Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER LoaderPaths
        Forwarded to Invoke-MsixAutoFixFromAnalysis.
    .PARAMETER IgnoreUpdaters

    .PARAMETER IgnorePluginDirectories

    .PARAMETER LegacyPluginFix
    .PARAMETER IgnoreNestedPackages
        Forwarded to Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER PreferManifestOverPsf
        Forwarded to Invoke-MsixAutoFixFromAnalysis.
    .OUTPUTS
        [pscustomobject] @{
            Output      [string]  path to the final (signed) package
            Passes      [object[]] per-pass summary objects
            FinalReport [pscustomobject] compatibility report from the last pass
            SignedOk    [bool]
            RunDirectory[string]  path to per-pass artefacts
        }

    .EXAMPLE
        Invoke-MsixAutoFixLoop -PackagePath app.msix -MaxPasses 5 `
            -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # On a test PC, also stop when a pass gives no new failures in a trace
        Invoke-MsixAutoFixLoop -PackagePath app.msix `
            -StopOn NoNewFixes,NoRegressions -CaptureTrace `
            -TraceDurationSeconds 30 `
            -Pfx cert.pfx -PfxPassword $pw -OutputPath app-fixed.msix

    .EXAMPLE
        # DryRun — only plan pass 1, do not write:
        Invoke-MsixAutoFixLoop -PackagePath app.msix -DryRun
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,

        [ValidateRange(1, 20)]
        [int]$MaxPasses = 5,

        [ValidateSet('NoNewFixes', 'NoRegressions')]
        [string[]]$StopOn = @('NoNewFixes'),

        [ValidateRange(0.0, 1.0)]
        [double]$MinConfidence = 0.85,

        # Trace options
        [switch]$CaptureTrace,
        [int]$TraceDurationSeconds = 30,
        [string]$TraceLogPath,

        # Output
        [string]$OutputPath,
        [switch]$DryRun,
        [Alias('NoSign')] [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword,

        # Pass-through to Invoke-MsixAutoFixFromAnalysis
        [string]$VcRuntimeSourceFolder,
        [string]$StartupTaskAppId,
        [string]$StartupTaskName,
        [string[]]$LoaderPaths,
        [switch]$IgnoreUpdaters,
        [switch]$IgnorePluginDirectories,
        [switch]$LegacyPluginFix,
        [switch]$IgnoreNestedPackages,
        [bool]$PreferManifestOverPsf = $true
    )

    if ($CaptureTrace -and $TraceLogPath) {
        throw '-CaptureTrace and -TraceLogPath are mutually exclusive.'
    }
    if ($CaptureTrace -and $SkipSigning) {
        throw '-CaptureTrace installs the changed package, and Windows installs only a signed one: leave out -SkipSigning.'
    }
    if ($CaptureTrace -and 'NoRegressions' -notin $StopOn) {
        Write-MsixLog -Level Warning -Message '-CaptureTrace does nothing without -StopOn NoRegressions.'
    }

    # A preview plans one pass on the package as it is and changes nothing.
    $preview = $DryRun -or $WhatIfPreference

    # Per-run working directory. It holds the reports, so -WhatIf makes it too.
    $runId  = [guid]::NewGuid().ToString('N').Substring(0, 12)
    $runDir = Join-Path -Path $env:TEMP -ChildPath "msix-autofix-loop-$runId"
    $null   = New-Item -ItemType Directory -Path $runDir -Force -WhatIf:$false -Confirm:$false

    # Determine the working copy path.
    $targetPath = if ($OutputPath -and $OutputPath -ne $PackagePath -and -not $preview) {
        Copy-Item -LiteralPath $PackagePath -Destination $OutputPath -Force
        $OutputPath
    } else {
        $PackagePath
    }

    Write-MsixLog -Level Info -Message ("AutoFixLoop started: runId={0}  maxPasses={1}  stopOn={2}" `
        -f $runId, $MaxPasses, ($StopOn -join ','))
    Write-MsixLog -Level Info -Message "AutoFixLoop artefacts: $runDir"

    # --- Build the static arg hashtable for Invoke-MsixAutoFixFromAnalysis ---
    $fixArgs = @{
        MinConfidence         = $MinConfidence
        PreferManifestOverPsf = $PreferManifestOverPsf
        SkipSigning           = $true   # sign once at end
    }
    if ($VcRuntimeSourceFolder) { $fixArgs['VcRuntimeSourceFolder'] = $VcRuntimeSourceFolder }
    if ($StartupTaskAppId)      { $fixArgs['StartupTaskAppId']      = $StartupTaskAppId }
    if ($StartupTaskName)       { $fixArgs['StartupTaskName']       = $StartupTaskName }
    if ($LoaderPaths)           { $fixArgs['LoaderPaths']           = $LoaderPaths }
    if ($IgnoreUpdaters)        { $fixArgs['IgnoreUpdaters']        = $true }
    if ($IgnorePluginDirectories){ $fixArgs['IgnorePluginDirectories'] = $true }
    if ($LegacyPluginFix)       { $fixArgs['LegacyPluginFix']       = $true }
    if ($IgnoreNestedPackages)  { $fixArgs['IgnoreNestedPackages']  = $true }

    $passSummaries = [System.Collections.Generic.List[object]]::new()
    $finalReport   = $null
    $prevTracePath = $null
    $stopReason    = $null
    # Stages applied in earlier passes. A finding that stays after its fix (a
    # trace log that is read again, for one) plans the same stage every pass.
    $applied = New-Object 'System.Collections.Generic.HashSet[string]'

    for ($pass = 1; $pass -le $MaxPasses; $pass++) {
        Write-MsixLog -Level Info -Message "AutoFixLoop pass $pass / $MaxPasses"

        $passDir = Join-Path -Path $runDir -ChildPath "pass-$pass"
        $null = New-Item -ItemType Directory -Path $passDir -Force -WhatIf:$false -Confirm:$false

        # ── 1. Compatibility report ──
        $reportArgs = @{ PackagePath = $targetPath }
        if ($TraceLogPath) { $reportArgs['TraceLogPath'] = $TraceLogPath }

        $report = Get-MsixCompatibilityReport @reportArgs
        $finalReport = $report

        # Persist report for post-mortem
        # No BOM on emitted JSON (issue #146).
        _MsixWriteUtf8 -Path (Join-Path -Path $passDir -ChildPath 'report.json') `
                       -Text ($report | ConvertTo-Json -Depth 10 -Compress)

        # ── 2. Plan ──
        $plan = Invoke-MsixAutoFixFromAnalysis -Report $report @fixArgs -DryRun

        # The names and reasons say what the pass does; New-MsixRemediationPlan
        # makes a file with the commands.
        $stages = @($plan.Plan | Where-Object { $_ } | Select-Object -Property Stage, Reason)
        $planFile = [pscustomobject]@{ PackagePath = $targetPath; Plan = $stages; DryRun = [bool]$preview }
        _MsixWriteUtf8 -Path (Join-Path -Path $passDir -ChildPath 'plan.json') `
                       -Text (ConvertTo-Json -InputObject $planFile -Depth 5 -Compress)

        $passSummary = [pscustomobject]@{
            Pass          = $pass
            FindingCount  = @($report.Findings).Count
            StageCount    = $stages.Count
            TraceDelta    = $null
            StopReason    = $null
            ArtifactPath  = $passDir
        }

        # ── Preview: only first pass plan, then stop ──
        if ($preview) {
            Write-MsixLog -Level Info -Message '[DryRun] Pass 1 plan produced - exiting without writing.'
            $passSummary.StopReason = 'DryRun'
            $passSummaries.Add($passSummary)
            break
        }

        # ── 3. Stop: NoNewFixes ──
        $newStages = @($stages | Where-Object { $applied.Add("$($_.Stage)|$($_.Reason)") })
        if ($newStages.Count -eq 0) {
            Write-MsixLog -Level Info -Message "AutoFixLoop stopping: no new fixes planned (pass $pass)."
            $passSummary.StopReason = 'NoNewFixes'
            $stopReason = 'NoNewFixes'
            $passSummaries.Add($passSummary)
            break
        }

        # ── 4. Apply ──
        if ($PSCmdlet.ShouldProcess($targetPath, "AutoFix pass $pass")) {
            Invoke-MsixAutoFixFromAnalysis -Report $report -PackagePath $targetPath @fixArgs |
                Out-Null
        }

        Write-MsixLog -Level Info -Message "AutoFixLoop pass $pass applied."

        # ── 5. Optional trace capture + delta ──
        if ($CaptureTrace -and 'NoRegressions' -in $StopOn) {
            $tracePath = Join-Path -Path $passDir -ChildPath 'trace.pml'
            Write-MsixLog -Level Info -Message "AutoFixLoop: capturing trace ($TraceDurationSeconds s)..."
            $traced = $false
            try {
                if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install the package of pass $pass, trace the app and remove it again")) {
                    _MsixTraceChangedPackage -PackagePath $targetPath -OutputPml $tracePath -DurationSeconds $TraceDurationSeconds `
                        -Pfx $Pfx -PfxPassword $PfxPassword
                    $traced = $true
                }
            } catch {
                Write-MsixLog -Level Warning -Message "AutoFixLoop: trace capture failed on pass $pass - $_"
            }

            if ($prevTracePath -and $traced) {
                # Process Monitor records the whole PC: other programs fail differently every time.
                $programs = @(_MsixGetPackagePayloadPath -PackagePath $targetPath | Where-Object { $_ -like '*.exe' } |
                    ForEach-Object { [IO.Path]::GetFileName($_) } | Sort-Object -Unique)
                $delta = Compare-MsixTrace -Baseline $prevTracePath -Candidate $tracePath -ProcessName $programs
                _MsixWriteUtf8 -Path (Join-Path -Path $passDir -ChildPath 'trace-delta.json') `
                               -Text ($delta | ConvertTo-Json -Depth 10 -Compress)

                # A program that runs always has some failures, such as a DLL that it looks for in
                # its own folder first. Without any the app did not run, and that says nothing
                # about the package.
                $empty = @(
                    if ($delta.Summary.BaselineRowCount -eq 0)  { $prevTracePath }
                    if ($delta.Summary.CandidateRowCount -eq 0) { $tracePath }
                )
                if ($empty) {
                    Write-MsixLog -Level Warning -Message ("AutoFixLoop: no comparison in pass $pass, because the app did not run during $($empty -join ' and '). " +
                        'See whether it starts, or give it more time with -TraceDurationSeconds.')
                    $traced = $tracePath -notin $empty      # the next pass needs a trace in which the app ran
                } else {
                    $passSummary.TraceDelta = $delta.Summary
                    if ('NoRegressions' -in $StopOn -and $delta.Summary.IntroducedCount -eq 0) {
                        Write-MsixLog -Level Info -Message "AutoFixLoop stopping: no regressions introduced (pass $pass)."
                        $passSummary.StopReason = 'NoRegressions'
                        $stopReason = 'NoRegressions'
                        $passSummaries.Add($passSummary)
                        break
                    }
                }
            }
            if ($traced) { $prevTracePath = $tracePath }
        }

        $passSummaries.Add($passSummary)

        if ($pass -eq $MaxPasses) {
            Write-MsixLog -Level Warning -Message "AutoFixLoop: reached MaxPasses ($MaxPasses) without a stop condition."
            $stopReason = 'MaxPasses'
        }
    }

    # ── 6. Sign once ──
    $signedOk = $false
    if (-not $preview) {
        if (-not $SkipSigning) {
            try {
                if ($PSCmdlet.ShouldProcess($targetPath, 'Sign package')) {
                    _MsixSignPackage -PackagePath $targetPath -Pfx $Pfx -PfxPassword $PfxPassword
                    $signedOk = $true
                    Write-MsixLog -Level Info -Message "AutoFixLoop: package signed - $targetPath"
                }
            } catch {
                Write-MsixLog -Level Warning -Message "AutoFixLoop: signing failed, the package is left unsigned - $_"
            }
        } else {
            Write-MsixLog -Level Info -Message 'AutoFixLoop: skipping signing (-SkipSigning).'
        }
    }

    $stopReasonStr = if ($null -ne $stopReason) { $stopReason } else { 'MaxPasses' }
    Write-MsixLog -Level Info -Message ("AutoFixLoop complete: passes={0}  stopReason={1}  output={2}" `
        -f $passSummaries.Count, $stopReasonStr, $targetPath)

    return [pscustomobject]@{
        Output       = $targetPath
        Passes       = [object[]]$passSummaries
        FinalReport  = $finalReport
        SignedOk     = $signedOk
        RunDirectory = $runDir
        StopReason   = $stopReason
    }
}
