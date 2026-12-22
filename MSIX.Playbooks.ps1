# =============================================================================
# Playbook bus
# -----------------------------------------------------------------------------
# A playbook is a curated sequence of fixer cmdlet calls that targets a
# specific package fingerprint (Identity Name regex, signer subject regex,
# Application Executable leaf regex, or any combination). The bus reads
# playbooks from the files under .\playbooks\, matches them against a
# package, and runs the steps as a single signed pass.
#
# Why this exists:
#   - EXAMPLES.md is documentation — non-executable.
#   - The auto-fix orchestrator is fingerprint-blind (it reacts to findings).
#   - For well-known applications we want a deterministic, named recipe that
#     captures domain knowledge: which fixers, in which order, with which
#     arguments. Playbooks are that recipe.
#
# SECURITY: a playbook can come from someone else, so it can only describe
# changes to the package. The file is read as data, never run (literal values
# only), a step can only be a command that changes a package
# (_MsixGetStepCommand), and it cannot choose which file that is
# (_MsixGetStepArgument).
#
# Anatomy of a playbook (.ps1 file that holds one hashtable):
#
#   @{
#       Name        = 'Notepad++'
#       Description = 'Sparse shell merge + write virtualisation exclusions'
#       Match       = @{
#           IdentityName     = '^Notepad\+\+$|^Notepad$'      # regex
#           ExecutableLeaf   = '^notepad\+\+\.exe$'           # regex (optional)
#           PublisherSubject = 'Notepad\+\+ Team'             # regex (optional)
#       }
#       Steps = @(
#           @{ Cmdlet = 'Import-MsixSparseShellExtension'; Args = @{ NestedPackagePath = 'VFS\ProgramFilesX64\Notepad++\contextMenu\NppShell.msix' } }
#           @{ Cmdlet = 'Set-MsixFileSystemWriteVirtualization'; Args = @{ ExcludedDirectories = @(
#                '$(KnownFolder:LocalAppData)',
#                '$(KnownFolder:RoamingAppData)',
#                'VFS/ProgramFilesX64/Notepad++/plugins'
#                'VFS/ProgramFilesX64/Notepad++/themes'
#                'VFS/ProgramFilesX64/Notepad++/userDefineLangs'
#             ) } }
#           @{ Cmdlet = 'Remove-MsixUpdaterArtifact';  Args = @{} }
#           @{ Cmdlet = 'Remove-MsixUninstallerArtifact'; Args = @{} }
#       )
#   }
#
# Match semantics: ALL conditions in -Match must succeed (AND across keys).
# A missing condition is "any". An empty Match block matches everything.
# =============================================================================

# Default playbook search roots. Callers can append more via -SearchPath.
$script:MsixPlaybookSearchRoots = @(
    (Join-Path -Path $PSScriptRoot -ChildPath 'playbooks')
)

function _MsixReadPlaybookFile {
    # The hashtable in a playbook file. Read from the syntax tree, so listing
    # the playbooks in a folder runs nothing that is in them.
    param([Parameter(Mandatory)] [string]$Path)
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$errors)
    if ($errors) { throw "line $($errors[0].Extent.StartLineNumber): $($errors[0].Message)" }
    $statement = @($ast.EndBlock.Statements)
    if (-not $statement) { return $null }
    $table = $null
    if ($statement.Count -eq 1 -and -not $ast.ParamBlock -and -not $ast.BeginBlock -and -not $ast.ProcessBlock) {
        $pipeline = $statement[0]
        if ($pipeline -is [System.Management.Automation.Language.ReturnStatementAst]) { $pipeline = $pipeline.Pipeline }
        if ($pipeline -is [System.Management.Automation.Language.PipelineAst] -and $pipeline.PipelineElements.Count -eq 1 -and
            $pipeline.PipelineElements[0] -is [System.Management.Automation.Language.CommandExpressionAst]) {
            $table = $pipeline.PipelineElements[0].Expression
        }
    }
    if ($table -isnot [System.Management.Automation.Language.HashtableAst]) {
        throw 'the file must hold one hashtable (@{ ... }) and nothing else; it is read as data, not run.'
    }
    try { return $table.SafeGetValue() }
    catch { throw "only literal values are allowed; the file is read as data, not run. $($_.Exception.Message)" }
}

function _MsixGetStepCommand {
    <#
    The command that a playbook or remediation-plan step names, or an error.

    A step may only change the package: an Add, Import, Remove, Set or Update
    command of this module that takes -PackagePath and -SkipSigning. Being
    exported by the module is not enough, because that also covers commands
    that start any program (Invoke-MsixProcess).

    Looked up in the module's own export table: no wildcard, and no alias or
    function of the same name in the caller's session.
    #>
    [OutputType([System.Management.Automation.FunctionInfo])]
    param(
        [AllowEmptyString()] [string]$Name,
        [Parameter(Mandatory)] [string]$Step
    )
    $command = $null
    $exported = $ExecutionContext.SessionState.Module.ExportedFunctions
    if ($Name -and $exported.ContainsKey($Name)) { $command = $exported[$Name] }
    if (-not $command) { throw "$Step references '$Name', an unknown cmdlet or one that is not from the MSIX module." }
    if ($command.Name -notmatch '^(Add|Import|Remove|Set|Update)-' -or
        -not $command.Parameters.ContainsKey('PackagePath') -or -not $command.Parameters.ContainsKey('SkipSigning')) {
        throw "$Step references '$Name', which does not change a package. A step can only use the module's Add-, Import-, Remove-, Set- and Update- commands that have -PackagePath and -SkipSigning."
    }
    return $command
}

function _MsixGetStepArgument {
    <#
    The arguments for one step: its own, on the package the caller chose, and
    without signing, which happens once after the last step.

    A step cannot set the files and the certificate itself. An -OutputPath in a
    file from someone else could overwrite any file, for one.
    #>
    [OutputType([hashtable])]
    param(
        [Parameter(Mandatory)] [System.Management.Automation.FunctionInfo]$Command,
        [AllowNull()] [System.Collections.IDictionary]$Argument,
        [Parameter(Mandatory)] [string]$PackagePath,
        [Parameter(Mandatory)] [string]$Step
    )
    $callArgs = @{}
    if ($Argument) {
        foreach ($key in @($Argument.PSBase.Keys)) {
            # The full name: PowerShell also takes an alias or the first letters.
            try { $name = $Command.ResolveParameter($key).Name }
            catch { throw "$Step ($($Command.Name)): $($_.Exception.Message)" }
            if ($name -in 'PackagePath', 'OutputPath', 'UnsignedOutputPath', 'Pfx', 'PfxPassword') {
                throw "$Step ($($Command.Name)) sets -$name. A step works on the package that is being changed, and signing comes after the last step: remove this argument."
            }
            $callArgs[$name] = $Argument[$key]
        }
    }
    $callArgs['PackagePath'] = $PackagePath
    $callArgs['SkipSigning'] = $true
    return $callArgs
}

function Get-MsixPlaybook {
    <#
    .SYNOPSIS
        Loads playbook files from disk and returns the parsed objects.

    .DESCRIPTION
        Scans every *.ps1 under -SearchPath (default: the module's
        playbooks\ folder) and collects the hashtable in each. The files are
        read as data and never run: a playbook with variables, commands or
        other code is skipped. Bad playbooks (code, missing Name, missing
        Steps, etc.) are skipped with a warning so one bad file doesn't break
        the bus.

    .PARAMETER SearchPath
        Override the default search roots. Pass one or more directory
        paths; each is scanned recursively for *.ps1 files.

    .OUTPUTS
        [pscustomobject[]] one per loaded playbook (PSTypeName MsixPlaybook).

    .EXAMPLE
        Get-MsixPlaybook | Format-Table Name, Description
    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param([string[]]$SearchPath)

    $roots = @($SearchPath; $script:MsixPlaybookSearchRoots) | Where-Object { $_ } | Sort-Object -Unique

    $loaded = @()
    foreach ($root in $roots) {
        if (-not (Test-Path -LiteralPath $root)) { continue }
        foreach ($file in Get-ChildItem -LiteralPath $root -Filter '*.ps1' -File -Recurse -ErrorAction SilentlyContinue) {
            try {
                $pb = _MsixReadPlaybookFile -Path $file.FullName
                if (-not $pb)                       { Write-MsixLog -Level Warning -Message "Playbook '$($file.Name)' is empty — skipped."; continue }
                if (-not $pb.Name)                  { Write-MsixLog -Level Warning -Message "Playbook '$($file.Name)' has no Name — skipped."; continue }
                if (-not $pb.Steps -or $pb.Steps.Count -eq 0) { Write-MsixLog -Level Warning -Message "Playbook '$($pb.Name)' has no Steps — skipped."; continue }
                $loaded += [pscustomobject]@{
                    PSTypeName  = 'MsixPlaybook'
                    Name        = [string]$pb.Name
                    Description = [string]($pb.Description)
                    Match       = if ($pb.Match) { $pb.Match } else { @{} }
                    Steps       = @($pb.Steps)
                    SourceFile  = $file.FullName
                }
            } catch {
                Write-MsixLog -Level Warning -Message "Failed to load playbook '$($file.Name)': $_"
            }
        }
    }
    return $loaded
}

function Find-MsixPlaybook {
    <#
    .SYNOPSIS
        Returns the playbook(s) whose Match block fits the supplied package
        fingerprint.

    .DESCRIPTION
        Reads the package's manifest (no full unpack — uses Get-MsixManifest)
        to extract Identity Name, the first Application's Executable leaf,
        and Publisher subject. Then evaluates each loaded playbook's Match
        block against those values. Multiple playbooks can match — the
        caller chooses (e.g. by Name) which to run.

        Match keys (all optional; missing key = any):
          IdentityName       regex matched against Package/Identity/@Name
          ExecutableLeaf     regex matched against the first Application
                             Executable attribute's leaf filename
          PublisherSubject   regex matched against Package/Identity/@Publisher

    .PARAMETER PackagePath
        The .msix or AppxManifest.xml to fingerprint.

    .PARAMETER SearchPath
        Forwarded to Get-MsixPlaybook.

    .OUTPUTS
        [pscustomobject[]] matched playbooks. Empty array when none match.
        .EXAMPLE
        # Which playbook matches this package?
        Find-MsixPlaybook -PackagePath app.msix

    #>
    [CmdletBinding()]
    [OutputType([object[]])]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [string[]]$SearchPath
    )

    $playbooks = Get-MsixPlaybook -SearchPath $SearchPath
    if (-not $playbooks) { return @() }

    [xml]$manifest = Get-MsixManifest -Path $PackagePath
    $identityName    = $manifest.Package.Identity.GetAttribute('Name')
    $publisherSubj   = $manifest.Package.Identity.GetAttribute('Publisher')
    $firstApp        = @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ }) | Select-Object -First 1
    $exeAttr         = if ($firstApp) { $firstApp.GetAttribute('Executable') } else { $null }
    $exeLeaf         = if ($exeAttr) { $exeAttr.Split('\')[-1] } else { $null }

    $matched = @()
    foreach ($pb in $playbooks) {
        $m = $pb.Match
        if ($m.IdentityName     -and $identityName  -notmatch $m.IdentityName)     { continue }
        if ($m.ExecutableLeaf   -and ($null -eq $exeLeaf -or $exeLeaf -notmatch $m.ExecutableLeaf)) { continue }
        if ($m.PublisherSubject -and $publisherSubj -notmatch $m.PublisherSubject) { continue }
        $matched += $pb
    }
    return $matched
}

function Invoke-MsixPlaybook {
    <#
    .SYNOPSIS
        Runs the Steps of a playbook against a package as a single signed
        pass (or unsigned with -SkipSigning / -NoSign).

    .DESCRIPTION
        Each Step is a hashtable with two keys:
          Cmdlet = '<Cmdlet-Name>'
          Args   = @{ Param1 = 'Value1'; ... }

        For every step the playbook bus:
          1. Verifies that the cmdlet is one of this module's commands that
             change a package (refuses anything else). All steps are checked
             before the first one runs.
          2. Injects -PackagePath. A step cannot set it, or any other path
             the package is written to.
          3. Forces -SkipSigning on every intermediate step so the final
             signing pass is a single deterministic call at the end.
          4. With -DryRun, prints the plan and stops without running.

    .PARAMETER PackagePath
        The .msix to act on.

    .PARAMETER Playbook
        A playbook object from Get-MsixPlaybook / Find-MsixPlaybook, OR a
        playbook NAME — when a name is given, the bus matches it against
        Find-MsixPlaybook results, requiring an exact name match.

    .PARAMETER DryRun
        Print the resolved plan and exit without executing.

    .PARAMETER OutputPath
        Forwarded to the final signing call. Same semantics as
        Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER Pfx
        Forwarded to the final signing call. Same semantics as
        Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER PfxPassword
        Forwarded to the final signing call. Same semantics as
        Invoke-MsixAutoFixFromAnalysis.

    .PARAMETER SkipSigning
        Forwarded to the final signing call. Same semantics as
        Invoke-MsixAutoFixFromAnalysis.
    .EXAMPLE
        Find-MsixPlaybook -PackagePath app.msix |
            Invoke-MsixPlaybook -PackagePath app.msix -DryRun
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [Parameter(Mandatory, ValueFromPipeline)] $Playbook,
        [switch]$DryRun,
        [string]$OutputPath,
        [Alias('NoSign')] [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    process {
    # Resolve playbook by name if a string was supplied.
    if ($Playbook -is [string]) {
        $candidates = @(Find-MsixPlaybook -PackagePath $PackagePath | Where-Object Name -eq $Playbook)
        if ($candidates.Count -eq 0) { throw "No playbook named '$Playbook' matches '$PackagePath'." }
        if ($candidates.Count -gt 1) { throw "Multiple playbooks named '$Playbook' — pass the object instead." }
        $Playbook = $candidates[0]
    }

    Write-MsixLog -Level Info -Message "Playbook: $($Playbook.Name) ($($Playbook.Steps.Count) step(s))"

    $current = if ($OutputPath) { $OutputPath } else { $PackagePath }

    # Check every step before the first one changes anything.
    $i = 0
    $calls = @(foreach ($step in $Playbook.Steps) {
        $i++
        $cmd = _MsixGetStepCommand -Name ([string]$step.Cmdlet) -Step "Step $i"
        [pscustomobject]@{
            Command  = $cmd
            Argument = _MsixGetStepArgument -Command $cmd -Argument $step.Args -PackagePath $current -Step "Step $i"
        }
    })

    if ($current -ne $PackagePath -and -not $DryRun) {
        Copy-Item -LiteralPath $PackagePath -Destination $current -Force
    }

    $i = 0
    foreach ($call in $calls) {
        $i++
        $cmd      = $call.Command
        $callArgs = $call.Argument
        Write-MsixLog -Level Info -Message "  Step $i / $($calls.Count): $($cmd.Name)"
        foreach ($k in $callArgs.Keys) { Write-MsixLog -Level Debug -Message "    $k = $($callArgs[$k])" }

        if (-not $DryRun -and $PSCmdlet.ShouldProcess($current, "Playbook '$($Playbook.Name)' step ${i}: $($cmd.Name)")) {
            & $cmd @callArgs
        }
    }

    if ($DryRun) {
        Write-MsixLog -Level Info -Message '[DryRun] Plan only — package unchanged.'
        return [pscustomobject]@{
            Playbook    = $Playbook.Name
            PackagePath = $current
            DryRun      = $true
            Steps       = $Playbook.Steps.Count
        }
    }

    if (-not $SkipSigning) {
        Write-MsixLog -Level Info -Message '==> Sign'
        _MsixSignPackage -PackagePath $current -Pfx $Pfx -PfxPassword $PfxPassword
    } else {
        Write-MsixLog -Level Info -Message 'NoSign requested; package left unsigned.'
    }

    return [pscustomobject]@{
        Playbook    = $Playbook.Name
        PackagePath = $current
        DryRun      = $false
        Steps       = $Playbook.Steps.Count
    }
    }   # end process block
}
