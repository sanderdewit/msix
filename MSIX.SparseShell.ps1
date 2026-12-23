# =============================================================================
# Sparse shell-extension merge
# -----------------------------------------------------------------------------
# Some packages ship an inner *.msix (a "sparse" sub-package) that declares a
# COM SurrogateServer shell extension. When the outer package installs into
# the read-only WindowsApps store, the inner package cannot be activated —
# the surrogate host (dllhost.exe) cannot traverse into the nested .msix at
# runtime, and the inner manifest's Path attributes are relative to the
# inner package's own root, not the outer VFS layout.
#
# Import-MsixSparseShellExtension lifts the inner manifest's declarations
# (Extensions and any required namespaces) into the outer manifest, rewrites
# every com:Class/@Path to be package-relative under the outer VFS, copies
# the inner payload (DLLs, resources, etc.) alongside, optionally deletes
# the now-unused inner .msix, then repacks/signs atomically.
# =============================================================================

function _MsixExpandPackageZip {
    <#
    Extracts a package as a plain zip, without the manifest validation that
    MakeAppx unpack does. A package stores its file names percent-encoded
    ('My%20File.dll'), which ZipFile.ExtractToDirectory leaves as they are, so
    each name is decoded here. SECURITY: decoding can produce '..\', so every
    path is checked to stay below -Destination.
    #>
    param(
        [Parameter(Mandatory)] [string]$Path,
        [Parameter(Mandatory)] [string]$Destination
    )
    Add-Type -AssemblyName System.IO.Compression
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $root = [IO.Path]::GetFullPath($Destination).TrimEnd('\') + '\'
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        foreach ($entry in $zip.Entries) {
            $name = [Uri]::UnescapeDataString($entry.FullName).Replace('/', '\')
            if ($name.EndsWith('\')) { continue }      # a folder entry
            $target = [IO.Path]::GetFullPath([IO.Path]::Combine($root, $name))
            if (-not $target.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) {
                throw "the file name '$($entry.FullName)' points outside the package."
            }
            $null = [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))
            [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
        }
    } finally {
        $zip.Dispose()
    }
}

function Import-MsixSparseShellExtension {
    <#
    .SYNOPSIS
        Merges a nested (sparse) inner .msix package's COM shell-extension
        declarations into the outer package's manifest so the surrogate host
        can activate them post-install.

    .DESCRIPTION
        Outer/inner package pattern:

          outer.msix
            └── VFS\ProgramFilesX64\App\contextMenu\Inner.msix     ← sparse
                  └── AppxManifest.xml (declares com:Class etc.)
                  └── ShellExt.dll

        The inner package is not deployable from inside the outer package —
        Windows cannot install a sub-package out of WindowsApps, and the COM
        surrogate cannot traverse the inner zip to load the DLL.

        The fix is to:

          1. Copy the inner payload (DLLs, resources, …) into the outer VFS
             at the same path the inner package sat at.
          2. Lift every <*:Extension> element from the inner manifest's
             <Package><Extensions> into the outer manifest's <Package><Extensions>,
             and the COM server and Explorer context menus of an inner
             Application into the outer Application that starts the same program
             (else the first one). A COM class or menu that the outer package
             already declares is skipped.
          3. Rewrite com:Class/@Path to be package-relative — prepending the
             outer-VFS directory the inner sat in.
          4. Delete the now-unused inner .msix (unless -KeepInnerPackage).
          5. Bump MaxVersionTested to 17763+ (desktop4 context menus require
             Win10 1809 or later).
          6. Repack + atomically sign (mirrors Remove-MsixUninstallerArtifact).

    .PARAMETER PackagePath
        Outer .msix file to mutate.

    .PARAMETER NestedPackagePath
        Package-relative path to the inner .msix. When omitted, the function
        calls Get-MsixNestedPackageCandidate and picks the first candidate
        (warns if there is more than one).

    .PARAMETER OutputPath
        Write the repacked package here instead of overwriting -PackagePath.

    .PARAMETER SkipSigning
        Don't sign the repacked package. Alias: -NoSign.

    .PARAMETER Pfx
        Forwarded to the shared sign/move path.

    .PARAMETER PfxPassword
        Forwarded to the shared sign/move path.

    .PARAMETER UnsignedOutputPath
        Forwarded to the shared sign/move path.
    .PARAMETER KeepInnerPackage
        Preserve the inner .msix file inside the outer package. Default is to
        delete it because, after the merge, it has no consumer.

    .OUTPUTS
        [pscustomobject] with NestedPackagePath, BasePath, ExtensionsMerged,
        FilesCopied, PathsFixed, Output.
        .EXAMPLE
        # Merge a nested sparse package's shell extension into the outer package
        Import-MsixSparseShellExtension -PackagePath app.msix -SkipSigning

    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [string]$NestedPackagePath,
        [string]$OutputPath,
        [Alias('NoSign')] [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword,
        [string]$UnsignedOutputPath,
        [switch]$KeepInnerPackage
    )

    $toolsRoot = Get-MsixToolsRoot
    $fileinfo  = Get-Item -LiteralPath $PackagePath -ErrorAction Stop
    $workspace = New-MsixWorkspace -PackageName "$($fileinfo.BaseName)-sparse"
    # NOTE: normalized to long-form below after creation — $env:TEMP can carry
    # an 8.3 short segment (SANDER~1) while Get-ChildItem returns long-form
    # FullNames, and the payload-copy step computes relative paths by
    # Substring($inner.Length). A short/long mismatch chops the wrong number of
    # characters, which mis-filed the inner AppxManifest.xml under a corrupt
    # 'NN\AppxManifest.xml' path inside the outer VFS (0.73.0 nested-package bug).
    $inner     = Join-Path -Path $env:TEMP -ChildPath ("msix-inner-{0}" -f ([guid]::NewGuid().ToString('N').Substring(0,8)))

    try {
        # ── Unpack outer ──────────────────────────────────────────────────
        $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('unpack', '/p', $fileinfo.FullName, '/d', $workspace, '/o')
        Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx unpack (outer)'

        # ── Resolve the nested package path ──────────────────────────────
        if (-not $NestedPackagePath) {
            $candidates = @(Get-MsixNestedPackageCandidate -PackagePath $PackagePath)
            if (-not $candidates -or $candidates.Count -eq 0) {
                Write-MsixLog -Level Info -Message 'No nested package found inside the outer .msix; nothing to merge.'
                _MsixCopyUnchangedPackage -PackagePath $fileinfo.FullName -OutputPath $OutputPath -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword
                return
            }
            if ($candidates.Count -gt 1) {
                Write-MsixLog -Level Warning -Message ("Multiple nested packages found ({0}). Picking the first: {1}. Pass -NestedPackagePath to be explicit." -f $candidates.Count, $candidates[0].Path)
            }
            $NestedPackagePath = $candidates[0].Path
        }

        $innerPkg = Join-Path -Path $workspace -ChildPath $NestedPackagePath
        if (-not (Test-Path -LiteralPath $innerPkg)) {
            # The caller may have passed only the leaf name (some NestedPackage
            # findings carry just 'NppShell.msix', not the package-relative path).
            # Resolve it by searching the unpacked outer package for the file.
            $leaf  = Split-Path -Path $NestedPackagePath -Leaf
            $match = Get-ChildItem -LiteralPath $workspace -Recurse -File -Filter $leaf -ErrorAction SilentlyContinue |
                Select-Object -First 1
            if ($match) {
                $innerPkg          = $match.FullName
                $NestedPackagePath = $match.FullName.Substring($workspace.Length + 1)
                Write-MsixLog -Level Info -Message "Resolved nested package '$leaf' to '$NestedPackagePath'."
            } else {
                # Not present (e.g. an external/sparse reference, or already
                # stripped). Nothing to merge — skip gracefully rather than
                # aborting the whole auto-fix run.
                Write-MsixLog -Level Warning -Message "Nested package '$NestedPackagePath' is referenced but not present inside the package; skipping the sparse-shell merge."
                _MsixCopyUnchangedPackage -PackagePath $fileinfo.FullName -OutputPath $OutputPath -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword
                return
            }
        }

        # ── Compute base path (the directory the inner package sat in) ──
        # NestedPackagePath looks like 'VFS\ProgramFilesX64\App\sub\Inner.msix';
        # $basePath = 'VFS\ProgramFilesX64\App\sub' (no trailing separator).
        $basePath = Split-Path -Parent $NestedPackagePath
        if ($null -eq $basePath) { $basePath = '' }
        Write-MsixLog -Level Info -Message "Sparse merge: inner='$NestedPackagePath' basePath='$basePath'"

        # ── Unpack inner ──────────────────────────────────────────────────
        # NOT MakeAppx: it VALIDATES the manifest during unpack, and a sparse
        # inner package legitimately references files outside itself (e.g.
        # NppShell's Application Executable="notepad++.exe" lives in the OUTER
        # package) — MakeAppx rejects that with 0x80080204 "file ... doesn't
        # exist in the package". We only READ the inner package (manifest +
        # payload copy), so plain zip extraction is exactly equivalent and
        # cannot trip over validation.
        New-Item -ItemType Directory -Path $inner -Force -WhatIf:$false -Confirm:$false | Out-Null
        $inner = (Get-Item -LiteralPath $inner).FullName   # long-form (see note above)
        try {
            _MsixExpandPackageZip -Path $innerPkg -Destination $inner
        } catch {
            throw "Extracting the nested package '$NestedPackagePath' failed: $($_.Exception.Message)"
        }

        # ── Load both manifests via the XML-safe helper ──────────────────
        $outerManifestPath = Join-Path -Path $workspace -ChildPath 'AppxManifest.xml'
        $innerManifestPath = Join-Path -Path $inner -ChildPath 'AppxManifest.xml'
        $outerXml = Get-MsixManifest -Path $outerManifestPath
        $innerXml = Get-MsixManifest -Path $innerManifestPath

        $outerPkgEl = $outerXml.DocumentElement   # <Package>
        $innerPkgEl = $innerXml.DocumentElement

        # ── Merge namespace declarations ─────────────────────────────────
        # For every xmlns:* on the inner <Package> not already present on the
        # outer <Package>, copy it across. Prefer Add-MsixManifestNamespace
        # when the prefix is one we know (it also updates IgnorableNamespaces).
        $outerExistingUris = [System.Collections.Generic.HashSet[string]]::new()
        foreach ($a in $outerPkgEl.Attributes) {
            if ($a.Prefix -eq 'xmlns' -or $a.Name -eq 'xmlns') {
                $null = $outerExistingUris.Add($a.Value)
            }
        }
        foreach ($a in $innerPkgEl.Attributes) {
            $isNs = ($a.Prefix -eq 'xmlns') -or ($a.Name -eq 'xmlns')
            if (-not $isNs) { continue }
            if ($outerExistingUris.Contains($a.Value)) { continue }

            $prefix = if ($a.Prefix -eq 'xmlns') { $a.LocalName } else { $null }
            $known  = if ($prefix) { Get-MsixManifestNamespaceUri -Prefix $prefix } else { $null }
            if ($prefix -and $known -and $known -eq $a.Value) {
                Add-MsixManifestNamespace -Manifest $outerXml -Prefix $prefix
            } elseif ($prefix) {
                # Unknown prefix — set the xmlns attribute directly
                $outerPkgEl.SetAttribute("xmlns:$prefix", $a.Value)
                Write-MsixLog -Level Debug -Message "Merged unknown namespace prefix '$prefix' -> $($a.Value)"
            }
            $null = $outerExistingUris.Add($a.Value)
        }

        # ── Copy inner payload into outer VFS ─────────────────────────────
        $skipNames = @(
            'AppxManifest.xml',
            'AppxBlockMap.xml',
            'AppxSignature.p7x',
            '[Content_Types].xml',
            'Resources.pri',
            'resources.pri'
        )
        $destRoot = if ($basePath) { (Join-Path -Path $workspace -ChildPath $basePath) } else { $workspace }
        if (-not (Test-Path -LiteralPath $destRoot)) {
            New-Item -ItemType Directory -Path $destRoot -Force | Out-Null
        }

        $filesCopied = 0
        foreach ($item in Get-ChildItem -LiteralPath $inner -Recurse -File -ErrorAction SilentlyContinue) {
            $rel = $item.FullName.Substring($inner.Length).TrimStart('\','/')
            # Skip top-level package metadata files
            if ($skipNames -contains $item.Name) {
                # only skip when at the inner root, not deeper
                $top = ($rel -split '[\\/]')[0]
                if ($top -eq $item.Name) { continue }
            }
            # Skip AppxMetadata\* (always under that folder name at root)
            if ($rel -match '^AppxMetadata[\\/]') { continue }

            $destPath = Join-Path -Path $destRoot -ChildPath $rel
            $destDir  = Split-Path -Parent $destPath
            if ($destDir -and -not (Test-Path -LiteralPath $destDir)) {
                New-Item -ItemType Directory -Path $destDir -Force | Out-Null
            }
            Copy-Item -LiteralPath $item.FullName -Destination $destPath -Force
            $filesCopied++
        }
        Write-MsixLog -Level Info -Message "Sparse merge: copied $filesCopied file(s) into '$basePath'"

        # ── Lift the declarations into the outer manifest ─────────────────
        # Package-level extensions go to the package level. A sparse package
        # declares its shell extension inside its Application (Notepad++'s
        # NppShell.msix, VS Code's code_x64.appx), so the COM server and the
        # Explorer menus of an inner Application go to the Application that
        # starts the same program, else to the first one. Its other extensions
        # (aliases, protocols) belong to the inner package and stay behind.
        $shellCategories = 'windows.comServer', 'windows.fileExplorerContextMenus',
                           'windows.fileExplorerClassicContextMenuHandler', 'windows.fileExplorerClassicDragDropContextMenuHandler'
        $lifts = @(
            foreach ($extNode in @($innerPkgEl.SelectNodes("*[local-name()='Extensions']/*[local-name()='Extension']"))) {
                [pscustomobject]@{ Node = $extNode; Program = $null }
            }
            foreach ($innerApp in @($innerPkgEl.SelectNodes("*[local-name()='Applications']/*[local-name()='Application']"))) {
                foreach ($extNode in @($innerApp.SelectNodes("*[local-name()='Extensions']/*[local-name()='Extension']"))) {
                    if ($extNode.GetAttribute('Category') -notin $shellCategories) { continue }
                    [pscustomobject]@{ Node = $extNode; Program = [string](Split-Path -Path ("0\" + $innerApp.GetAttribute('Executable')) -Leaf) }
                }
            }
        )

        $extensionsMerged = 0
        $pathsFixed       = 0
        foreach ($lift in $lifts) {
            # ImportNode (deep) so foreign-namespace nodes keep their URIs.
            $cloned = $outerXml.ImportNode($lift.Node, $true)
            $category = $cloned.GetAttribute('Category')

            # What the outer package already declares stays as it is: MakeAppx
            # rejects a COM class that is declared twice.
            $declared = @($outerXml.SelectNodes("//*[local-name()='Class']/@Id") | ForEach-Object { $_.Value.Trim('{', '}') })
            if ($category -ne 'windows.comServer') {
                $declared = @($outerXml.SelectNodes("//*[local-name()='Extension' and @Category='$category']//@Clsid") | ForEach-Object { $_.Value.Trim('{', '}') })
            }
            $known = @($cloned.SelectNodes("descendant::*[local-name()='Class']/@Id | descendant::*/@Clsid") |
                Where-Object { $_.Value.Trim('{', '}') -in $declared })
            foreach ($attribute in $known) {
                $element = $attribute.OwnerElement
                Write-MsixLog -Level Info -Message "Sparse merge: $category for $($attribute.Value) is already declared; skipping."
                # The element and the containers that it leaves empty.
                while ($element -and -not [object]::ReferenceEquals($element, $cloned)) {
                    $parent = $element.ParentNode
                    $null = $parent.RemoveChild($element)
                    $element = if ($parent.SelectSingleNode('*')) { $null } else { $parent }
                }
            }
            if ($known -and -not $cloned.SelectSingleNode('*')) { continue }

            # Rewrite every com:Class/@Path inside this subtree: it is relative
            # to the folder the inner package sat in.
            $stack = [System.Collections.Generic.Stack[System.Xml.XmlNode]]::new()
            $stack.Push($cloned)
            while ($stack.Count -gt 0) {
                $n = $stack.Pop()
                if ($n.NodeType -eq [System.Xml.XmlNodeType]::Element -and $n.LocalName -eq 'Class') {
                    $pathAttr = $n.Attributes['Path']
                    if ($pathAttr -and $pathAttr.Value) {
                        $old = $pathAttr.Value
                        $alreadyRelative = (
                            $old -match '^[A-Za-z]:[\\/]' -or
                            $old.StartsWith('VFS\') -or
                            $old.StartsWith('VFS/') -or
                            $old.StartsWith('\\')
                        )
                        if (-not $alreadyRelative) {
                            $new = if ($basePath) { (Join-Path -Path $basePath -ChildPath $old) } else { $old }
                            $pathAttr.Value = $new
                            $pathsFixed++
                            Write-MsixLog -Level Info -Message "Sparse merge: Path '$old' -> '$new'"
                        } else {
                            Write-MsixLog -Level Debug -Message "Sparse merge: leaving already-rooted Path '$old' alone"
                        }
                        if (-not (Test-Path -LiteralPath (Join-Path -Path $workspace -ChildPath $pathAttr.Value) -PathType Leaf)) {
                            Write-MsixLog -Level Warning -Message "Sparse merge: '$($pathAttr.Value)', the server of COM class $($n.GetAttribute('Id')), is not in the package."
                        }
                    }
                }
                foreach ($c in $n.ChildNodes) { $stack.Push($c) }
            }

            if ($null -eq $lift.Program) {
                $null = (_MsixGetOrCreatePackageExtensions -Manifest $outerXml).AppendChild($cloned)
            } else {
                $outerApps = @($outerXml.SelectNodes("/*/*[local-name()='Applications']/*[local-name()='Application']"))
                $outerApp = @($outerApps | Where-Object {
                    $program = _MsixGetApplicationProgram -Workspace $workspace -Application $_
                    $program -and (Split-Path -Path "0\$program" -Leaf) -eq $lift.Program
                }) + $outerApps | Select-Object -First 1
                if (-not $outerApp) { throw "The outer package has no Application to take the shell extension of '$NestedPackagePath'." }
                $target = _MsixGetOrCreateApplicationExtensions -Manifest $outerXml -AppId $outerApp.GetAttribute('Id')
                $null = $target.SelectSingleNode("*[local-name()='Extensions']").AppendChild($cloned)
            }
            $extensionsMerged++
        }
        if (-not $extensionsMerged) {
            Write-MsixLog -Level Warning -Message "Sparse merge: '$NestedPackagePath' has no declaration that the outer package needs; only its files are merged."
        }

        # ── Delete the inner .msix unless asked to keep ──────────────────
        if (-not $KeepInnerPackage) {
            if ($PSCmdlet.ShouldProcess($innerPkg, 'Remove nested .msix')) {
                Remove-Item -LiteralPath $innerPkg -Force -ErrorAction SilentlyContinue
                Write-MsixLog -Level Info -Message "Sparse merge: removed inner package '$NestedPackagePath'"
            }
        }

        # ── Bump MaxVersionTested for desktop4 context menus ─────────────
        Set-MsixManifestMaxVersionTested -Manifest $outerXml -MinBuild 17763

        # ── Save merged outer manifest ───────────────────────────────────
        Save-MsixManifest -Manifest $outerXml -Path $outerManifestPath

        # ── Repack — atomic scratch / sign / move ────────────────────────
        $target  = if ($OutputPath) { $OutputPath } else { $fileinfo.FullName }
        $scratch = Join-Path -Path $env:TEMP -ChildPath ("msix-sparse-{0}{1}" -f ([guid]::NewGuid().ToString('N').Substring(0,8)), ([System.IO.Path]::GetExtension($target)))
        $packOk  = $false
        try {
            $r = Invoke-MsixProcess -FilePath (_MsixToolPath -Name 'MakeAppx.exe' -Root $toolsRoot) -ArgumentList @('pack', '/p', $scratch, '/d', $workspace, '/o')
            Assert-MsixProcessSuccess -Result $r -Operation 'MakeAppx pack'
            $packOk = $true
            if (-not $SkipSigning) {
                _MsixSignPackage -PackagePath $scratch -Pfx $Pfx -PfxPassword $PfxPassword
            }
            Move-Item -LiteralPath $scratch -Destination $target -Force
            return [pscustomobject]@{
                NestedPackagePath = $NestedPackagePath
                BasePath          = $basePath
                ExtensionsMerged  = $extensionsMerged
                FilesCopied       = $filesCopied
                PathsFixed        = $pathsFixed
                Output            = $target
            }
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
        _MsixRemoveScratch -Path $inner
    }
}
