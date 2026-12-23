@{
    ModuleVersion     = '0.75.11'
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
## v0.75.11 (app isolation, measured on running apps)

FIXED: app isolation, measured on running apps in Windows Sandbox.
- Add-MsixAppIsolation -Mode AppSilo gave an app that did not start. Windows
  reads the silo settings from MaxVersionTested 10.0.26226.0 on, which is set for
  you now. Isolate the packages that older versions made this way again.
- In a silo the app keeps its COM server, context menu and toast activation, with
  MakeAppx from Windows SDK 10.0.26100 or later. It can start that server itself.
  PSF works in both modes, but for its file redirection.
- MakeAppx refused many isolated packages: with a startup task, service, firewall
  rule, share target and more, or with -AppId. runFullTrust stays when something
  needs it, and the log says what.
- An alias or startup task of the app now starts it isolated too.
- AutoFix with -AddAppIsolation no longer takes PSF out. It adds the PSF fixups
  that work in an isolated app, and in AppSilo mode also COM servers and menus.
- Remove-MsixAppIsolation changes only the apps that are isolated, and has
  -MinVersion to undo what -Mode AppSilo raised.
- Test-MsixIsolation says what the process will get. Get-MsixIsolationCapability
  and Get-MsixIsolationAdvice name only capabilities that exist and help.

## v0.75.10 (start scripts that can stop an app, and other smaller fixes)

FIXED: Package Support Framework.
- -StopOnScriptError did nothing. When a start script fails now, the app does not
  start and the user gets a message.
- New: -ExecutionPolicy for start and end scripts. Windows clients allow no
  scripts by default, and the app then starts without its script.
- A fixup can be for one program ('process'). Those of an accelerator went to
  every application.
- With PSF for both, a 64-bit program could not start a 32-bit program of the same
  package, or the other way round.
- Add-MsixPsfV2 warns when the package lacks the VC++ runtime that PSF needs, and
  AutoFix bundles it with -VcRuntimeSourceFolder.
- Add-MsixSplashScreen is obsolete: PSF has no splash screen.

FIXED: AutoFix.
- Invoke-MsixAutoFixLoop -CaptureTrace traced the installed version, not the
  package it had just changed. It compares only the programs in the package.
- New-MsixRemediationPlan takes the plan of AutoFix, for a file to review first.
- The Notepad++ playbook matches a repackaged Notepad++, and
  Invoke-MsixBulkAnalysis -Resume analyses failed packages again.

FIXED: Add-MsixCapability for webcam and other device capabilities, 32-bit COM
classes that were not found, no file at -OutputPath when nothing had to change,
registry DWORDs of 0x80000000 and higher, and examples with parameters that do
not exist.

FIXED: signing tries again when the timestamp server misses a request, and says
what signtool's error code means.

CHANGED: New-MsixSelfSignedCertificate does not leave the private key in your
certificate store, unless you add -KeepInStore. A copy of the certificate without
it stays in Cert:\CurrentUser\CA, where Windows puts one.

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

FIXED: Get-MsixVcRuntimeReference and Add-MsixVcRuntimeBundle.
- They know all DLLs of the redistributable now, also vcomp140.dll, mfcm140u.dll and
  msvcp140_atomic_wait.dll. -SourceFolder must hold every DLL that the package
  imports (#153): use the Redist <version>\<arch> folder. Programs made with VC++
  2010-2013 also need msvcr100/110/120 and msvcp100/110/120 in it.
- Helper programs in other folders get the runtime too, next to the program.
- The DLLs that the runtime itself imports are bundled with it.

## v0.75.5 (VC++ runtime bundling: real import tables, debug CRT, per-program architecture)

FIXED: the same two commands.
- They read the import table of every program and DLL. Before, they did not see an
  import after the first 8 MB of a file, and took text for one.
- The debug runtime (vcruntime140d.dll) may not be bundled. It gives a warning now,
  and the other DLLs are bundled; before, the whole bundle failed.
- Every program gets DLLs of its own architecture, not that of the package.

NEW: Get-MsixVcRuntimeReference returns Imports, MissingImports and MissingDebug, and
Add-MsixVcRuntimeBundle returns Copied and Warnings.

Full history: CHANGELOG.md.
'@
        }
    }
}

