@{
    ModuleVersion     = '0.75.9'
    GUID              = 'a3f1c2d4-8e5b-4f7a-9c3d-1b2e4f6a8c0d'
    Author            = 'Sander de Wit'
    Description       = 'Enterprise-grade MSIX packaging automation. PSF (TMurgent) injection with the full RegLegacy + MFR fixup palette, context menus, signing, CI/CD pipeline, compatibility investigation (procmon + DebugView trace parsing), sandbox debug helper, App Attach VHDX/CIM generator, Win32 App Isolation, AppData helpers, accelerator import, deployment-script templates, heuristic heuristic auto-fixers (uninstaller / Run-key / VC runtime / capability / splash / alias / version-bump), package compare, and a Pester test suite.'
    PowerShellVersion = '5.1'
    RootModule        = 'MSIX.psm1'

    FunctionsToExport = @(
        'Add-MsixAlias',
        'Add-MsixAppExtension',
        'Add-MsixAppExtensionHost',
        'Add-MsixAppIsolation',
        'Add-MsixAutoPlayHandler',
        'Add-MsixCapability',
        'Add-MsixComServerExtension',
        'Add-MsixDiagnosticTrace',
        'Add-MsixEvidence',
        'Add-MsixFileExplorerContextMenu',
        'Add-MsixFileTypeAssociation',
        'Add-MsixFirewallRule',
        'Add-MsixFontExtension',
        'Add-MsixFullTrustProcess',
        'Add-MsixLegacyContextMenu',
        'Add-MsixLoaderSearchPathOverride',
        'Add-MsixManifestNamespace',
        'Add-MsixPackageCertificate',
        'Add-MsixPackageDependency',
        'Add-MsixProtocolHandler',
        'Add-MsixPsfV2',
        'Remove-MsixPsf',
        'Add-MsixRuntimeDependency',
        'Add-MsixService',
        'Add-MsixShareTarget',
        'Add-MsixShellHandlerExtension',
        'Add-MsixShellVerbExtension',
        'Add-MsixSplashScreen',
        'Add-MsixStandardScript',
        'Add-MsixStartMenuFolder',
        'Add-MsixStartupTask',
        'Add-MsixToastActivator',
        'Add-MsixVcRuntimeBundle',
        'Assert-MsixProcessSuccess',
        'Compare-MsixPackage',
        'Compare-MsixTrace',
        'ConvertFrom-MsixTraceLine',
        'ConvertFrom-MsixTraceToFinding',
        'ConvertFrom-MsixYamlAccelerator',
        'ConvertTo-MsixFinding',
        'ConvertTo-MsixLegacyFinding',
        'ConvertTo-MsixModificationPackage',
        'ConvertTo-MsixSarif',
        'ConvertTo-MsixReportHtml',
        'Copy-MsixHostAppDataIntoPackage',
        'Expand-MsixBundle',
        'Export-MsixRemediationPlan',
        'Dismount-MsixAppAttachImage',
        'Find-MsixPlaybook',
        'Get-MsixAliasCandidate',
        'Get-MsixAppRuntimeVersion',
        'Get-MsixBundleInfo',
        'Get-MsixBundledRuntime',
        'Get-MsixCapabilityHint',
        'Get-MsixCompatibilityReport',
        'Get-MsixComServerEntry',
        'Get-MsixContainerAppData',
        'Get-MsixDebugRecommendation',
        'Get-MsixDebugViewVersion',
        'Get-MsixDesktopShortcutCandidate',
        'Get-MsixFindingConfidence',
        'Get-MsixFontCandidate',
        'Get-MsixHeuristicFinding',
        'Get-MsixInfo',
        'Get-MsixIsolationCapability',
        'Get-MsixIsolationAdvice',
        'Test-MsixIsolation',
        'Get-MsixKnownCapability',
        'Get-MsixLimitation',
        'Get-MsixManifest',
        'Get-MsixManifestApplication',
        'Get-MsixManifestApplications',
        'Get-MsixManifestNamespaceUri',
        'Get-MsixMfrKnownFolder',
        'Get-MsixMgrVersion',
        'Get-MsixNestedPackageCandidate',
        'Get-MsixOrphanedAppData',
        'Get-MsixPackageCertificateCandidate',
        'Get-MsixPackageStorageSummary',
        'Get-MsixPlaybook',
        'Get-MsixPluginExtensionPoint',
        'Get-MsixProcMonFailure',
        'Get-MsixPsfBinariesVersion',
        'Get-MsixPublisherId',
        'Get-MsixRequiredAppRuntimeChannel',
        'Get-MsixRunKeyEntry',
        'Get-MsixSdkToolsVersion',
        'Get-MsixServiceEntry',
        'Get-MsixShellContextMenuEntry',
        'Get-MsixShellHandlerEntry',
        'Get-MsixStandardScript',
        'Get-MsixStaticAnalysis',
        'Get-MsixToolsRoot',
        'Get-MsixTraceFailure',
        'Get-MsixTraceOutput',
        'Get-MsixUninstallerCandidate',
        'Get-MsixUninstallRegistryEntry',
        'Get-MsixUpdaterCandidate',
        'Get-MsixVcRuntimeReference',
        'Import-MsixAccelerator',
        'Import-MsixRemediationPlan',
        'Import-MsixSparseShellExtension',
        'Initialize-MsixToolchain',
        'Install-MsixAppRuntime',
        'Install-MsixDebugView',
        'Install-MsixMgr',
        'Install-MsixProcMon',
        'Install-MsixPsfBinary',
        'Install-MsixSdkTool',
        'Invoke-MsixAccelerator',
        'Invoke-MsixAutoFix',
        'Invoke-MsixBundleOperation',
        'Invoke-MsixAutoFixFromAnalysis',
        'Invoke-MsixAutoFixLoop',
        'Invoke-MsixBulkAnalysis',
        'Invoke-MsixCommand',
        'Invoke-MsixContainerCommand',
        'Invoke-MsixInvestigation',
        'Invoke-MsixManifestTransform',
        'Invoke-MsixPipeline',
        'Invoke-MsixPlaybook',
        'Invoke-MsixProcess',
        'Invoke-MsixRemediationPlan',
        'Invoke-MsixProcMonCapture',
        'Invoke-MsixSelfSign',
        'Invoke-MsixSigning',
        'Merge-MsixFinding',
        'Mount-MsixAppAttachImage',
        'New-MsixAppAttachImage',
        'New-MsixBundle',
        'New-MsixAppInstallerFile',
        'New-MsixFinding',
        'New-MsixFrameworkPackage',
        'New-MsixManifestDocument',
        'New-MsixModificationPackage',
        'New-MsixRemediationPlan',
        'New-MsixMfrLocalRule',
        'New-MsixMfrTraditionalRule',
        'New-MsixPsfArgument',
        'New-MsixPsfConfig',
        'New-MsixPsfDynamicLibraryConfig',
        'New-MsixPsfEnvVarConfig',
        'New-MsixPsfFileRedirectionConfig',
        'New-MsixPsfJson',
        'New-MsixPsfMfrConfig',
        'New-MsixPsfRegLegacyConfig',
        'New-MsixPsfStartScriptConfig',
        'New-MsixPsfTraceConfig',
        'New-MsixPsfWaitForDebuggerConfig',
        'New-MsixSandboxConfig',
        'New-MsixSelfSignedCertificate',
        'New-MsixStandardScript',
        'New-MsixWorkspace',
        'Remove-MsixAppIsolation',
        'Remove-MsixDesktopShortcut',
        'Remove-MsixStartMenuEntry',
        'Remove-MsixShellRegistryArtifact',
        'Remove-MsixUninstallerArtifact',
        'Remove-MsixUpdaterArtifact',
        'Resolve-MsixDebugViewPath',
        'Resolve-MsixMgrPath',
        'Resolve-MsixProcMonPath',
        'Save-MsixManifest',
        'Select-MsixManifestNode',
        'Select-MsixManifestNodes',
        'Set-MsixBrandMetadata',
        'Set-MsixFileSystemWriteVirtualization',
        'Set-MsixInstalledLocationVirtualization',
        'Set-MsixLogFile',
        'Set-MsixLogLevel',
        'Set-MsixManifestIdentity',
        'Set-MsixManifestMaxVersionTested',
        'Set-MsixManifestPublisher',
        'Set-MsixMutablePackageDirectory',
        'Set-MsixRegistryWriteVirtualization',
        'Set-MsixScriptSignature',
        'Set-MsixToolsRoot',
        'Set-MsixToolVerification',
        'Start-MsixDebugSession',
        'Start-MsixSandbox',
        'Test-MsixAgainstLimitation',
        'Test-MsixAppAttachImage',
        'Test-MsixDeployment',
        'Test-MsixManifest',
        'Test-MsixPsfConfig',
        'Test-MsixRemediationPlan',
        'Test-MsixSignature',
        'Update-MsixAppRuntime',
        'Update-MsixDebugView',
        'Update-MsixMgr',
        'Update-MsixPackageVersion',
        'Update-MsixResourcePri',
        'Update-MsixProcMon',
        'Update-MsixPsfBinary',
        'Update-MsixSdkTool',
        'Update-MsixSigner',
        'Write-MsixLog'
    )

    AliasesToExport   = @(
        'add-MsixPsf',
        'Invoke-MsixSelfSignAndDebug',
        'ConvertFrom-MsixTraceToFindings',
        'Get-MsixAliasCandidates',
        'Get-MsixCapabilityHints',
        'Get-MsixComServerEntries',
        'Get-MsixDebugRecommendations',
        'Get-MsixDesktopShortcutCandidates',
        'Get-MsixFontCandidates',
        'Get-MsixHeuristicFindings',
        'Get-MsixBundledRuntimes',
        'Get-MsixIsolationCapabilities',
        'Get-MsixKnownCapabilities',
        'Get-MsixLimitations',
        'Get-MsixMfrKnownFolders',
        'Get-MsixNestedPackageCandidates',
        'Get-MsixPluginExtensionPoints',
        'Get-MsixProcMonFailures',
        'Get-MsixRunKeyEntries',
        'Get-MsixPackageCertificateCandidates',
        'Get-MsixServiceEntries',
        'Get-MsixShellContextMenuEntries',
        'Get-MsixShellHandlerEntries',
        'Get-MsixStandardScripts',
        'Get-MsixTraceFailures',
        'Get-MsixUninstallerCandidates',
        'Get-MsixUninstallRegistryEntries',
        'Get-MsixUpdaterCandidates',
        'Get-MsixVcRuntimeReferences',
        'Get-PublisherIdFromPublisher',
        'Install-MsixPsfBinaries',
        'Install-MsixSdkTools',
        'Invoke-MsixCmd',
        'New-MsixPsfArguments',
        'Remove-MsixDesktopShortcuts',
        'Remove-MsixUninstallerArtifacts',
        'start-MsixCmd',
        'Test-MsixAgainstLimitations',
        'Update-MsixPsfBinaries',
        'Update-MsixSdkTools'
    )

    PrivateData = @{
        PSData = @{
            Tags        = @('MSIX','PSF','Packaging','AppX','WindowsApps',
                            'ContextMenu','Investigation','ProcMon','Accelerator',
                            'AppData','AppAttach','VHDX','CIM','AppIsolation',
                            'Sandbox','TMurgent','MFR','VcRuntime','Compare',
                            'Enterprise','CICD','Pester')
            ProjectUri  = 'https://github.com/sanderdewit/msix'
            LicenseUri  = 'https://github.com/sanderdewit/msix/blob/main/LICENSE.md'
            ReleaseNotes = @'
## v0.75.9 (writes to fixed folders, and three settings that did nothing)

FIXED: a write to C:\Program Files\<app> or C:\ProgramData\<app> that fails gave
no finding. The report names the folder now, from a trace or a Process Monitor
capture, and AutoFix adds PSF FileRedirection for it. No manifest setting helps
there. "Path not found" counts too, in a folder with a name from the package.
A denied read, or a call of another program on the PC, is no finding there.

FIXED: a key under HKLM that the app only looked for counted as a denied write,
and AutoFix added PSF for it.

FIXED: New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative wrote a
rule that PSF does not read. Run Add-MsixPsfV2 -Fixups @() once on a package
with such a rule. Rules for a folder outside the package also work in a package
without a VFS folder now, and in a 32-bit program for C:\Program Files.

FIXED: Set-MsixRegistryWriteVirtualization -ExcludedKeys gave a package that
MakeAppx refuses, or whose list Windows ignores. It raises MaxVersionTested to
20348 now.

## v0.75.8 (the setting that lets an app write in its own folder)

FIXED: for an app that may not write in its own folder, the report advised
Set-MsixFileSystemWriteVirtualization and AutoFix applied it. The write still
fails with it: it is about AppData only. Both use
Set-MsixInstalledLocationVirtualization now (Windows 10 2004 and later), for
files that look writable, a denied write in a trace, and plugin folders. A DLL
that the app saves there loads, which it does not with PSF. What the app writes
in %APPDATA% stays behind when the package is removed.

FIXED: the report suggested Set-MsixRegistryWriteVirtualization for a denied
write under HKLM. That is about HKCU. Only PSF RegLegacyFixups helps there.

For Windows 10 before 2004, pass -PreferManifestOverPsf $false: AutoFix then
uses PSF FileRedirection for the app's own folder.

CHANGED: the finding ManifestFix:FileSystemWriteVirtualization is now
ManifestFix:InstalledLocationVirtualization, also in SARIF, and AutoFix has one
stage with that name. Make a report from an older version again.

## v0.75.7 (bug fixes from a review of the whole module)

FIXED: signing without -Pfx. Every cmdlet that changes a package failed after
the repack ("Cannot bind argument to parameter 'Pfx'"). It signs with the
certificate of the package's publisher from the certificate store now, also when
the store holds others.

FIXED: Add-MsixCapability and Update-MsixPackageVersion on Windows PowerShell
5.1, capabilities next to a DeviceCapability, manifests without
IgnorableNamespaces, and -WhatIf runs that left the unpacked package in TEMP.

FIXED: Package Support Framework.
- Every application of a package gets PSF, not only the first one, and the
  program decides between the 32-bit and 64-bit files, not its path.
- The settings of EnvVarFixup, DynamicLibraryFixup and RegLegacyFixups were
  written in a form PSF does not read, and PSF then loaded no fixup at all. Run
  Add-MsixPsfV2 -Fixups @() once on a package made by an older version.
- A second Add-MsixPsfV2 merges -AppOptions, -WorkingDirectory and new settings
  instead of ignoring them, and no longer makes the launcher start itself.
- Remove-MsixPsf and Add-MsixSplashScreen use the launcher's config.json, not
  one of the app itself.
- Install-MsixPsfBinary no longer picks PSF's debug build.

FIXED: Add-MsixComServerExtension wrote an entry that Windows does not know. The
class is registered now. It needs MaxVersionTested 20348, which is set for you.

FIXED: AutoFix and its reports.
- Invoke-MsixAutoFixLoop hung as soon as there was something to fix.
- -DeduplicateBundledRuntime deleted the files of a self-contained app.
- A leftover uninstaller turned off write virtualization.
- Two nested packages were not merged, COM servers in captured packages were not
  found, and the report kept one suggested fix of each kind.
- Compare-MsixTrace -ProcessName hid every failure in a text trace.
- Invoke-MsixProcMonCapture recorded cmd.exe instead of the app, and
  Get-MsixProcMonFailure could not read the capture.

FIXED: Import-MsixSparseShellExtension kept names such as My%20File.dll, and left
out a shell extension that is declared inside an application (Notepad++).

FIXED: Invoke-MsixBundleOperation gave the bundle a version made from today's
date. It keeps its version now, or takes -BundleVersion.

CHANGED: remediation plans run and can be imported again. A playbook could start
any program. Playbooks and plans are read as data now, hold only the module's
package-changing cmdlets, and are checked before the first step runs. Export a
plan with step arguments again if an older version made it.

## v0.75.6 (VC++ runtime bundling: the whole redistributable, helper programs, the runtime's own imports)

FIXED: redistributable DLLs that packages import were not on the known list, so
they were never reported or bundled: msvcp140_atomic_wait.dll (TortoiseGit),
vcomp140.dll (a Paint.NET plugin), msvcp140_codecvt_ids.dll,
vcruntime140_threads.dll, vccorlib140.dll, mfcm140.dll, mfcm140u.dll and
vcamp140.dll. Their debug names are reported, never bundled. The source folder
must hold every DLL a package imports (#153): point -SourceFolder at the Redist
<version>\<arch> folder, which has the MFC, OpenMP and CXXAMP folders next to
the CRT. VC++ 2010-2013 programs also need msvcr100/110/120 and msvcp100/110/120
in it, from Microsoft's VC++ 2010, 2012 or 2013 redistributable.

FIXED: helper programs in other folders got no runtime. Windows looks for a
program's DLLs next to the program, but only the first executable's folder got
them (Erlang/OTP's lib\os_mon\priv\bin\*.exe, Install.exe, erl_call.exe). Every
other folder with a program that misses its runtime now gets the DLLs its own
files import, under the same conflict rules. Get-MsixVcRuntimeReference counts a
copy for a program only in its own folder or the VFS system folder of its
architecture (VFS\SystemX64, VFS\SystemX86), so such a program is reported even
when the first executable's folder has the DLL, and a copy in another folder
(Tableau's bundled Java runtime) no longer counts for it.

FIXED: the runtime's own imports were not bundled. x64 msvcp140.dll imports
vcruntime140_1.dll and mfcm140u.dll imports mfc140u.dll, so a program that
imports only the first still failed without the redistributable.
Add-MsixVcRuntimeBundle reads the import tables of the source DLLs and copies
what they need into the same folder.

## v0.75.5 (VC++ runtime bundling: real import tables, debug CRT, per-program architecture)

FIXED: imports past the first 8 MB of a file were never seen.
Get-MsixVcRuntimeReference string-scanned only the first 8 MB of each .exe/.dll.
Plex's 37 MB PlexMediaServer.dll names CONCRT140.dll at 33.3 MB, so concrt140.dll
was not bundled and Plex stopped at "CONCRT140.dll was not found".
- The scan now reads the PE import table and delay-import table: the headers and
  the DLL names only, so a large file costs a few small reads.
- A file without a readable import table is scanned whole, in blocks.
- Names that are only text in a file no longer count. In the packages checked,
  every bundle abort on ucrtbase.dll was such text (System.Private.CoreLib.dll,
  Electrum, TortoiseGit, FileSeek).

FIXED: a debug CRT reference aborted the whole bundle. Erlang/OTP's
beam.debug.smp.dll imports ucrtbased.dll, vcruntime140d.dll, msvcp140d.dll and
vcruntime140_1d.dll, which no redist folder holds. Add-MsixVcRuntimeBundle threw
"Only 3 of 7 ...", and erl.exe shipped without vcruntime140.dll. The debug CRT is
not redistributable, so it is never bundled now. A warning names those DLLs and
the files that import them, and the release DLLs are bundled as usual. A release
DLL that -SourceFolder lacks still fails the call (#153).

FIXED: DLLs were picked by the package architecture, not the importing
program's. An x86 package with x64 programs looked for an x86 vcruntime140_1.dll,
which does not exist, and threw. Each program now gets DLLs of its own
architecture:
- the package architecture next to the first executable, as before;
- another architecture next to its own programs.
A folder never gets a DLL that a program of another architecture needs or holds
there; only the main program's folder is filled anyway. Existing files are never
overwritten, and arm64 importers are reported. Each such gap is a warning.

NEW: Get-MsixVcRuntimeReference returns Imports (each DLL with its importing file
and that file's architecture), MissingImports and MissingDebug, and fills
PackagePath (it was empty). Missing counts a bundled DLL only for programs of its
architecture. Add-MsixVcRuntimeBundle returns Copied and Warnings, and scans its
own unpacked workspace instead of unpacking the package a second time.

Full history: CHANGELOG.md.
'@
        }
    }
}

