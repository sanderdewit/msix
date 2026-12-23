# =============================================================================
# Remediation plan round-trip
# -----------------------------------------------------------------------------
# Serialise, validate, and replay a structured remediation plan so operators
# can persist the plan, route it through change-control, and apply it
# deterministically against a later package build.
#
# Schema (YAML, all keys under a top-level `remediation:` block):
#
#   version:        1
#   generatedAt:    <ISO-8601>
#   generatedBy:    MSIX.PowerShell <version>
#   packageFingerprint:
#     identityName: <string>
#     publisher:    <string>
#     sha256:       <string>
#   findings:
#     - category:   <string>
#       confidence: <double>
#       symptom:    <string>
#   appliedFixes:
#     - cmdlet:     <cmdlet-name>
#       args:
#         <key>:    <value>
#   approval:
#     requiredBy:   <string>
#     notes:        <string>
#
# SECURITY: a step in appliedFixes may only change the package. The guard is
# the one of the playbook bus: _MsixGetStepCommand.
# =============================================================================

$script:_MsixPlanVersion = 1


# ---------------------------------------------------------------------------
# Private: minimal YAML writer and reader
# What one writes the other reads back: mappings, sequences and scalars, as
# _MsixConvertToNode returns them. Intentionally restricted - no tags, anchors,
# flow collections, multi-doc, or object instantiation. Same security stance as
# ConvertFrom-MsixYamlAccelerator.
# ---------------------------------------------------------------------------

function _MsixYamlScalar([object]$val) {
    if ($null -eq $val) { return 'null' }
    if ($val -is [bool] -or $val -is [switch]) { return ([bool]$val).ToString().ToLowerInvariant() }
    if ($val -is [datetime] -or $val -is [System.DateTimeOffset]) { return $val.ToString('o') }
    if ($val -is [System.ValueType]) { return [string]$val }
    if ($val -is [System.Collections.IDictionary]) { return '{}' }     # only an empty one gets here
    if ($val -is [array]) { return '[]' }
    $s = [string]$val
    if ($s -match '[\r\n\t]') {
        return '"' + $s.Replace('\', '\\').Replace('"', '\"').Replace("`r", '\r').Replace("`n", '\n').Replace("`t", '\t') + '"'
    }
    # Unquoted only when it can be nothing but text: '1.0' would come back as
    # the number 1, 'no' as $false, and ': ' or ' #' has a meaning of its own.
    if ($s -notmatch '^[A-Za-z_][\w \\/.()=+-]*$' -or $s -match '\s$' -or $s -match '^(true|false|yes|no|on|off|y|n|null)$') {
        return "'" + $s.Replace("'", "''") + "'"
    }
    return $s
}

function _MsixTestYamlBlock([object]$node) {
    # Does this node take lines of its own? Empty ones are written as {} or [].
    if ($node -is [System.Collections.IDictionary]) { return $node.PSBase.Count -gt 0 }
    return $node -is [array] -and $node.Length -gt 0
}

function _MsixYamlLine([object]$node, [int]$indent) {
    # The lines of one mapping or sequence. Two spaces deeper per level, also
    # inside a sequence: without that a step loses its arguments on import.
    $pad = ' ' * $indent
    if ($node -is [System.Collections.IDictionary]) {
        foreach ($key in @($node.PSBase.Keys)) {
            $value = $node[$key]
            if (_MsixTestYamlBlock -Node $value) {
                "$pad$(_MsixYamlScalar -Val $key):"
                _MsixYamlLine -Node $value -Indent ($indent + 2)
            } else {
                "$pad$(_MsixYamlScalar -Val $key): $(_MsixYamlScalar -Val $value)"
            }
        }
        return
    }
    foreach ($item in $node) {
        if (_MsixTestYamlBlock -Node $item) {
            # The dash stands in the indentation of the item's first line.
            $lines = @(_MsixYamlLine -Node $item -Indent ($indent + 2))
            "$pad- $($lines[0].Substring($indent + 2))"
            $lines | Select-Object -Skip 1
        } else {
            "$pad- $(_MsixYamlScalar -Val $item)"
        }
    }
}

function _MsixParseYaml([string[]]$Lines, [ref]$Pos, [int]$MinIndent) {
    # The mapping ([ordered]) or sequence (array) that starts at $Pos, or $null
    # when the next line is indented less than $MinIndent. A line that has no
    # place is an error: skipping it would run a step with other arguments than
    # the reviewer read in the file.
    $level = -1
    $list  = $null
    $map   = [ordered]@{}
    while ($Pos.Value -lt $Lines.Count) {
        $line = $Lines[$Pos.Value]
        $text = $line.Trim()
        if ($text -eq '' -or $text.StartsWith('#')) { $Pos.Value++; continue }
        $indent = $line.Length - $line.TrimStart().Length
        $isItem = $text -match '^-(\s|$)'
        if ($level -lt 0) {
            if ($indent -lt $MinIndent) { return $null }
            $level = $indent
            if ($isItem) { $list = [System.Collections.Generic.List[object]]::new() }
        }
        if ($indent -lt $level) { break }
        if ($indent -eq $level -and $null -ne $list -and -not $isItem) { break }     # the next key of the mapping around it
        if ($indent -gt $level -or ($isItem -and $null -eq $list)) {
            throw "Line $($Pos.Value + 1) is not where it can belong: '$text'"
        }

        $key = $null
        if ($null -ne $list) {
            $value = $text.Substring(1).Trim()
            if ($value -match '^-\s' -or $value -match "^('[^']*'|`"[^`"]*`"|[^:'`"\[{][^:]*):(\s|$)") {
                # "- key: value" is the first line of a mapping: read it as one,
                # with a space where the dash is.
                $Lines[$Pos.Value] = (' ' * ($indent + 1)) + $line.Substring($indent + 1)
                $list.Add((_MsixParseYaml -Lines $Lines -Pos $Pos -MinIndent ($level + 1)))
                continue
            }
        } elseif ($text -match "^(?<key>'(?:[^']|'')*'|`"[^`"]*`"|[^:'`"][^:]*):\s*(?<value>.*)$") {
            $value = $Matches['value']
            $key   = $Matches['key'].Trim()
            if ($key -match "^['`"]") { $key = _MsixUnquoteYaml -S $key }
            if ($map.Contains($key)) { throw "Line $($Pos.Value + 1) repeats the key '$key'." }
        } else {
            throw "Line $($Pos.Value + 1) is not a 'key: value' pair: '$text'"
        }
        $Pos.Value++

        if ($value -match '^[|>][+-]?$') {
            # A block of text, as a reviewer may type for the approval notes.
            $block = [System.Collections.Generic.List[string]]::new()
            while ($Pos.Value -lt $Lines.Count) {
                $next = $Lines[$Pos.Value]
                if ($next.Trim() -and $next.Length - $next.TrimStart().Length -le $level) { break }
                $block.Add($next.Trim())
                $Pos.Value++
            }
            $parsed = ($block -join $(if ($value.StartsWith('|')) { "`n" } else { ' ' })).Trim()
        } elseif ($value) {
            $parsed = _MsixUnquoteYaml -S $value
        } else {
            # A nested block, or nothing. A sequence may stand at the
            # indentation of its key.
            $next = $Pos.Value
            while ($next -lt $Lines.Count -and $Lines[$next] -match '^\s*(#|$)') { $next++ }
            $deeper = $level + 1
            if ($null -eq $list -and $next -lt $Lines.Count -and $Lines[$next] -match "^ {$level}-(\s|$)") { $deeper = $level }
            $parsed = _MsixParseYaml -Lines $Lines -Pos $Pos -MinIndent $deeper
        }
        if ($null -ne $list) { $list.Add($parsed) } else { $map[$key] = $parsed }
    }
    if ($null -ne $list) { return , $list.ToArray() }
    if ($level -lt 0) { return $null }
    return $map
}

function _MsixUnquoteYaml([string]$s) {
    $s = $s.Trim()
    if ($s.Length -ge 2 -and $s.StartsWith("'") -and $s.EndsWith("'")) {
        return $s.Substring(1, $s.Length - 2).Replace("''", "'")
    }
    if ($s.Length -ge 2 -and $s.StartsWith('"') -and $s.EndsWith('"')) {
        return [regex]::Replace($s.Substring(1, $s.Length - 2), '\\([\\"nrt])', {
            param($m)
            switch -CaseSensitive ($m.Groups[1].Value) { 'n' { "`n" } 'r' { "`r" } 't' { "`t" } default { $_ } }
        })
    }
    if ($s -in '', 'null', '~') { return $null }
    if ($s -eq '{}') { return [ordered]@{} }
    if ($s -eq '[]') { return , @() }
    if ($s -match '^-?\d+\.\d+$')  { return [double]$s }
    if ($s -match '^-?\d{1,9}$')    { return [int]$s }
    if ($s -match '^-?\d{10,18}$')  { return [long]$s }
    if ($s -in 'true','yes') { return $true }
    if ($s -in 'false','no') { return $false }
    return $s
}


# ---------------------------------------------------------------------------
# Public cmdlets
# ---------------------------------------------------------------------------

function New-MsixRemediationPlan {
    <#
    .SYNOPSIS
        Creates a new (in-memory) remediation plan object ready to be populated
        and exported.

    .DESCRIPTION
        Constructs the structured plan object that Export-MsixRemediationPlan
        serialises and Invoke-MsixRemediationPlan replays.

    .PARAMETER PackagePath
        Package the plan targets. Used to compute the identity fingerprint
        (Name, Publisher) so Test-MsixRemediationPlan can detect drift.

    .PARAMETER Findings
        Findings from Get-MsixStaticAnalysis / Get-MsixCompatibilityReport that
        motivated the fixes. Stored for audit purposes only — not replayed.

    .PARAMETER AppliedFixes
        Array of hashtables, each with 'Cmdlet' and 'Args' keys. The cmdlet is
        one of the module's Add-, Import-, Remove-, Set- and Update- commands
        that change a package. Example:
          @{ Cmdlet = 'Add-MsixPsfV2'; Args = @{ WorkingDirectory = 'VFS\...' } }

        Or the Plan that Invoke-MsixAutoFixFromAnalysis returns, with or without
        -DryRun. Its DeduplicateBundledRuntime stage is left out, with a
        warning: no command of the module removes a bundled runtime by itself.

    .OUTPUTS
        [pscustomobject] with PSTypeName 'MsixRemediationPlan'.

    .EXAMPLE
        # A plan with one step, written to a file for review
        New-MsixRemediationPlan -PackagePath app.msix -AppliedFixes @{
            Cmdlet = 'Add-MsixCapability'; Args = @{ Names = 'internetClient' }
        } | ForEach-Object { Export-MsixRemediationPlan -Plan $_ -Path plan.yaml }

    .EXAMPLE
        # What AutoFix would do, for someone else to approve
        $report = Get-MsixCompatibilityReport -PackagePath app.msix
        $auto   = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun
        $plan   = New-MsixRemediationPlan -PackagePath app.msix -Findings $report.Findings -AppliedFixes $auto.Plan
        Export-MsixRemediationPlan -Plan $plan -Path plan.yaml

    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [object[]]$Findings    = @(),
        [object[]]$AppliedFixes = @()
    )

    [xml]$manifest = Get-MsixManifest -Path $PackagePath
    $id  = $manifest.Package.Identity
    $sha = if (Test-Path -LiteralPath $PackagePath -PathType Leaf) {
        try { (Get-FileHash -LiteralPath $PackagePath -Algorithm SHA256).Hash.ToLowerInvariant() }
        catch { $null }
    } else { $null }

    $modVer = (Get-Module -Name MSIX -ErrorAction SilentlyContinue).Version
    if (-not $modVer) { $modVer = '0.0.0' }

    $findingSummaries = @($Findings | Where-Object { $_ } | ForEach-Object {
        [pscustomobject][ordered]@{
            category   = [string]$_.Category
            confidence = if ($_.PSObject.Properties['Confidence']) { [double]$_.Confidence } else { $null }
            symptom    = [string]$_.Symptom
        }
    })

    $steps = @(foreach ($fix in @($AppliedFixes | Where-Object { $_ })) {
        if (-not $fix.Stage) { $fix; continue }
        # A stage of AutoFix's plan. Half a stage can break the app, so it is
        # kept as a whole or not at all.
        try {
            foreach ($step in $fix.Steps) { $null = _MsixGetStepCommand -Name $step.Cmdlet -Step "Stage '$($fix.Stage)'" }
            $fix.Steps
        } catch {
            Write-MsixLog -Level Warning -Message "The remediation plan does not contain AutoFix's stage '$($fix.Stage)', which no command of the module can repeat. Run it with Invoke-MsixAutoFixFromAnalysis."
        }
    })
    $fixSummaries = @($steps | ForEach-Object {
        [pscustomobject][ordered]@{
            cmdlet = [string]$_.Cmdlet
            args   = if ($_.Args) { $_.Args } else { @{} }
        }
    })

    $plan = [pscustomobject][ordered]@{
        version            = $script:_MsixPlanVersion
        generatedAt        = (Get-Date -Format 'o')
        generatedBy        = "MSIX.PowerShell $modVer"
        packageFingerprint = [pscustomobject][ordered]@{
            identityName = $id.Name
            publisher    = $id.Publisher
            sha256       = $sha
        }
        findings     = $findingSummaries
        appliedFixes = $fixSummaries
        approval     = [pscustomobject][ordered]@{
            requiredBy = $null
            notes      = $null
        }
    }
    $plan.PSObject.TypeNames.Insert(0, 'MsixRemediationPlan')
    return $plan
}


function Export-MsixRemediationPlan {
    <#
    .SYNOPSIS
        Serialises a remediation plan to a YAML file.

    .DESCRIPTION
        Writes a human-readable, change-control-friendly YAML file that can be
        reviewed, edited (approval.notes / approval.requiredBy), and later
        replayed via Import-MsixRemediationPlan + Invoke-MsixRemediationPlan.

        The YAML emitter is intentionally restricted (no external dependency,
        no dynamic object instantiation). The same safety stance as the
        Accelerator YAML parser.

    .PARAMETER Plan
        A MsixRemediationPlan object from New-MsixRemediationPlan.

    .PARAMETER Path
        Destination file (e.g. .\remediation.yaml). UTF-8 without BOM.

    .EXAMPLE
        $auto = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun
        $plan = New-MsixRemediationPlan -PackagePath app.msix -AppliedFixes $auto.Plan
        Export-MsixRemediationPlan -Plan $plan -Path .\app-remediation.yaml
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [psobject]$Plan,
        [Parameter(Mandatory)] [string]$Path
    )

    $yaml = @(
        '# MSIX Remediation Plan - do not edit version or packageFingerprint'
        'remediation:'
        _MsixYamlLine -Node (_MsixConvertToNode -Value $Plan) -Indent 2
        ''
    ) -join "`n"

    if ($PSCmdlet.ShouldProcess($Path, 'Write remediation plan')) {
        [IO.File]::WriteAllText($Path, $yaml, [Text.UTF8Encoding]::new($false))
        Write-MsixLog -Level Info -Message "Remediation plan written: $Path"
    }
}


function Import-MsixRemediationPlan {
    <#
    .SYNOPSIS
        Parses a YAML remediation plan file and returns the plan object.

    .DESCRIPTION
        Reads and validates the YAML produced by Export-MsixRemediationPlan.
        Validation checks:
          - version field is present and equals the current schema version.
          - appliedFixes cmdlets are all commands of this module that change
            a package.
          - Required top-level keys are present, and every line is understood.

        Refuses to load a plan that fails any of these checks so a tampered
        or stale plan is caught before Invoke-MsixRemediationPlan runs.

    .PARAMETER Path
        Path to the .yaml file.

    .OUTPUTS
        [pscustomobject] with PSTypeName 'MsixRemediationPlan'.
        .EXAMPLE
        # Load a saved remediation plan for review or replay
        $plan = Import-MsixRemediationPlan -Path .\plan.yaml

    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path)) {
        throw "Remediation plan not found: $Path"
    }

    $lines = @(Get-Content -LiteralPath $Path -ErrorAction Stop)
    # Strip comment lines and find the 'remediation:' root key.
    $startIdx = -1
    for ($i = 0; $i -lt $lines.Count; $i++) {
        if ($lines[$i] -match '^\s*remediation\s*:') { $startIdx = $i + 1; break }
    }
    if ($startIdx -lt 0) {
        throw "Invalid remediation plan: missing 'remediation:' root key."
    }

    $pos = [ref]$startIdx
    try { $inner = _MsixParseYaml -Lines $lines -Pos $pos -MinIndent 1 }
    catch { throw "Invalid remediation plan '$Path'. $($_.Exception.Message)" }
    if ($inner -isnot [System.Collections.IDictionary]) { throw "Invalid remediation plan: 'remediation:' has no keys." }

    # --- Schema validation ---
    foreach ($req in 'version','generatedAt','generatedBy','packageFingerprint','appliedFixes') {
        if (-not $inner.Contains($req)) {
            throw "Invalid remediation plan: missing required key '$req'."
        }
    }
    if ([int]$inner['version'] -ne $script:_MsixPlanVersion) {
        throw ("Remediation plan version {0} is not supported (expected {1})." -f $inner['version'], $script:_MsixPlanVersion)
    }

    $fixes = @($inner['appliedFixes'] | Where-Object { $null -ne $_ })
    for ($i = 0; $i -lt $fixes.Count; $i++) {
        $fix = $fixes[$i]
        if ($fix -isnot [System.Collections.IDictionary] -or -not $fix['cmdlet']) { throw "appliedFixes[$i] is missing the 'cmdlet' key." }
        $unexpected = @($fix.PSBase.Keys | Where-Object { $_ -notin 'cmdlet', 'args' })
        if ($unexpected -or ($fix['args'] -and $fix['args'] -isnot [System.Collections.IDictionary])) {
            throw "appliedFixes[$i] ($($fix['cmdlet'])) may only have 'cmdlet' and 'args', with the arguments indented under 'args'. Module versions before 0.75.7 wrote arguments without their indentation; export such a plan again. Found: $(@($fix.PSBase.Keys) -join ', ')."
        }
        $null = _MsixGetStepCommand -Name $fix['cmdlet'] -Step "appliedFixes[$i]"
    }

    # --- Reconstruct the plan object ---
    $fp  = $inner['packageFingerprint']
    $apv = $inner['approval']

    $findingsList = @($inner['findings'] | Where-Object { $_ } | ForEach-Object {
        $f = $_
        [ordered]@{
            category   = if ($f -is [hashtable]) { $f['category'] } else { $f.category }
            confidence = if ($f -is [hashtable]) { $f['confidence'] } else { $f.confidence }
            symptom    = if ($f -is [hashtable]) { $f['symptom']   } else { $f.symptom   }
        }
    })

    $fixesList = @($fixes | Where-Object { $_ } | ForEach-Object {
        $fx = $_
        $cmdlet = if ($fx -is [hashtable]) { $fx['cmdlet'] } else { $fx.cmdlet }
        $argMap = if ($fx -is [hashtable]) { $fx['args']   } else { $fx.args   }
        [ordered]@{
            cmdlet = $cmdlet
            args   = if ($argMap) { $argMap } else { @{} }
        }
    })

    $plan = [pscustomobject][ordered]@{
        version            = [int]$inner['version']
        generatedAt        = [string]$inner['generatedAt']
        generatedBy        = [string]$inner['generatedBy']
        packageFingerprint = [pscustomobject][ordered]@{
            identityName = if ($fp -is [hashtable]) { $fp['identityName'] } else { $fp.identityName }
            publisher    = if ($fp -is [hashtable]) { $fp['publisher']    } else { $fp.publisher    }
            sha256       = if ($fp -is [hashtable]) { $fp['sha256']       } else { $fp.sha256       }
        }
        findings     = $findingsList
        appliedFixes = $fixesList
        approval     = [pscustomobject][ordered]@{
            requiredBy = if ($apv) { if ($apv -is [hashtable]) { $apv['requiredBy'] } else { $apv.requiredBy } } else { $null }
            notes      = if ($apv) { if ($apv -is [hashtable]) { $apv['notes']      } else { $apv.notes      } } else { $null }
        }
    }
    $plan.PSObject.TypeNames.Insert(0, 'MsixRemediationPlan')
    return $plan
}


function Test-MsixRemediationPlan {
    <#
    .SYNOPSIS
        Validates that a remediation plan is still applicable to a package.

    .DESCRIPTION
        Checks:
          1. Package identity (Name + Publisher) still matches the fingerprint
             recorded in the plan.
          2. Every cmdlet in appliedFixes is still a command of this module
             that changes a package.
          3. The SHA-256 of the package matches (with -StrictFingerprint).

        Returns a structured result so callers can decide whether to proceed.

    .PARAMETER Plan
        MsixRemediationPlan object (from Import-MsixRemediationPlan or
        New-MsixRemediationPlan).

    .PARAMETER PackagePath
        Package to validate against.

    .PARAMETER StrictFingerprint
        When set, also requires the package SHA-256 to match the plan's
        recorded value. Off by default so a re-signed package still passes.

    .OUTPUTS
        [pscustomobject] @{ IsValid; Errors[] }.
        .EXAMPLE
        # Validate a plan file without executing it
        Test-MsixRemediationPlan -Plan (Import-MsixRemediationPlan .\plan.yaml) -PackagePath app.msix

    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [psobject]$Plan,
        [Parameter(Mandatory)] [string]$PackagePath,
        [switch]$StrictFingerprint
    )

    $errors = [System.Collections.Generic.List[string]]::new()

    if (-not (Test-Path -LiteralPath $PackagePath)) {
        $errors.Add("Package not found: $PackagePath")
    } else {
        [xml]$manifest = Get-MsixManifest -Path $PackagePath
        $id = $manifest.Package.Identity
        $fp = $Plan.packageFingerprint

        if ($fp.identityName -and $id.Name -ne $fp.identityName) {
            $errors.Add("Identity.Name mismatch: plan='$($fp.identityName)' package='$($id.Name)'.")
        }
        if ($fp.publisher -and $id.Publisher -ne $fp.publisher) {
            $errors.Add("Identity.Publisher mismatch: plan='$($fp.publisher)' package='$($id.Publisher)'.")
        }
        if ($StrictFingerprint -and $fp.sha256) {
            $actual = (Get-FileHash -LiteralPath $PackagePath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actual -ne $fp.sha256) {
                $errors.Add("SHA-256 mismatch: plan='$($fp.sha256)' package='$actual'. Package may have been rebuilt.")
            }
        }
    }

    $i = 0
    foreach ($fix in @($Plan.appliedFixes)) {
        $name = if ($fix -is [hashtable]) { $fix['cmdlet'] } else { $fix.cmdlet }
        try { $null = _MsixGetStepCommand -Name $name -Step "appliedFixes[$i]" }
        catch { $errors.Add($_.Exception.Message) }
        $i++
    }

    return [pscustomobject]@{
        IsValid = $errors.Count -eq 0
        Errors  = [string[]]$errors
    }
}


function Invoke-MsixRemediationPlan {
    <#
    .SYNOPSIS
        Replays a validated remediation plan against a package.

    .DESCRIPTION
        Applies every step in appliedFixes against -PackagePath, using the
        same single-sign-at-end semantics as Invoke-MsixPlaybook:

          1. Validate the plan against the package (Test-MsixRemediationPlan).
             Throw if validation fails.
          2. For each fix step, verify that the cmdlet is a command of this
             module that changes a package, and that its arguments set no
             other package, output file or certificate.
          3. Force -SkipSigning on every intermediate step.
          4. Sign once at the end (unless -SkipSigning is set), with -Pfx or
             else a certificate from the certificate store.

        -DryRun prints the resolved call sequence without executing anything.

    .PARAMETER Plan
        MsixRemediationPlan to apply.

    .PARAMETER PackagePath
        The .msix file to act on.

    .PARAMETER OutputPath
        Write the result here (default: overwrite PackagePath).

    .PARAMETER DryRun
        Print the plan and exit without writing anything.

    .PARAMETER SkipSigning
        Signing controls forwarded to the final Invoke-MsixSigning call.

    .PARAMETER NoSign
        Signing controls forwarded to the final Invoke-MsixSigning call.

    .PARAMETER Pfx
        Signing controls forwarded to the final Invoke-MsixSigning call.

    .PARAMETER PfxPassword
        Signing controls forwarded to the final Invoke-MsixSigning call.
    .EXAMPLE
        $plan = Import-MsixRemediationPlan .\app-remediation.yaml
        Invoke-MsixRemediationPlan -Plan $plan -PackagePath app.msix `
            -Pfx cert.pfx -PfxPassword $pw
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [psobject]$Plan,
        [Parameter(Mandatory)] [string]$PackagePath,
        [string]$OutputPath,
        [switch]$DryRun,
        [Alias('NoSign')] [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    # --- Validation ---
    $check = Test-MsixRemediationPlan -Plan $Plan -PackagePath $PackagePath
    if (-not $check.IsValid) {
        throw "Remediation plan validation failed:`n" + ($check.Errors -join "`n")
    }

    $fixes = @($Plan.appliedFixes | Where-Object { $_ })
    Write-MsixLog -Level Info -Message "Remediation plan: $($fixes.Count) step(s) from '$($Plan.generatedBy)'"

    $current = if ($OutputPath) { $OutputPath } else { $PackagePath }

    # Check every step before the first one changes anything.
    $i = -1
    $calls = @(foreach ($fix in $fixes) {
        $i++
        $cmd = _MsixGetStepCommand -Name $fix.cmdlet -Step "appliedFixes[$i]"
        [pscustomobject]@{
            Command  = $cmd
            Argument = _MsixGetStepArgument -Command $cmd -Argument $fix.args -PackagePath $current -Step "appliedFixes[$i]"
        }
    })

    if ($DryRun) {
        foreach ($call in $calls) {
            $argsStr = ($call.Argument.GetEnumerator() | Sort-Object Key | ForEach-Object { "-$($_.Key) '$($_.Value)'" }) -join ' '
            Write-MsixLog -Level Info -Message "  [DryRun] $($call.Command.Name) $argsStr"
        }
        return
    }

    if ($current -ne $PackagePath -and $PSCmdlet.ShouldProcess($current, 'Copy package for remediation')) {
        Copy-Item -LiteralPath $PackagePath -Destination $current -Force
    }

    $i = 0
    foreach ($call in $calls) {
        $i++
        $cmd      = $call.Command
        $callArgs = $call.Argument
        Write-MsixLog -Level Info -Message "  Step $i / $($calls.Count): $($cmd.Name)"
        if ($PSCmdlet.ShouldProcess($current, "Remediation plan step ${i}: $($cmd.Name)")) {
            & $cmd @callArgs
        }
    }

    # --- Final sign ---
    if (-not $SkipSigning -and $PSCmdlet.ShouldProcess($current, 'Sign package')) {
        _MsixSignPackage -PackagePath $current -Pfx $Pfx -PfxPassword $PfxPassword
    }
}
