# Changelog

Full release history of the MSIX module. The published `ReleaseNotes`
field in `MSIX.psd1` is constrained to PSGallery's 10,600-character
limit and carries only the current version's highlights — everything
older lives here.

## v0.75.13 - 2026-12-23 — The log of PSF's own tracer

A package with `Add-MsixDiagnosticTrace` in it was run in Windows Sandbox (PSF v2026.07.01), and
DebugView saved the log the way the documentation says. The module read 8,334 lines and found no call
in them, without a warning.

### Fixed

- **`Get-MsixCompatibilityReport -TraceLogPath`, `Invoke-MsixAutoFixFromAnalysis` and `Compare-MsixTrace`
  read the log of PSF's TraceFixup now.** The module only knew a call on one line,
  `Func: <path> -> RESULT`. PSF writes a call in many pieces, and each piece is a line in DebugView:
  the function, the path, the access, the result. `Get-MsixTraceOutput` makes one object of them, also
  when two programs write at the same time. PSF does not write why `CreateFile` failed, so the reason
  comes from the function that Windows itself calls for it, `NtCreateFile`. For the registry there are
  only such functions. A call on one line is still read.

  A test program could not write 19 of its files and folders. In the package that AutoFix made from its
  log, all 19 worked. In a 32-bit program one still failed, a copy with `CopyFile`: that is an error in PSF.
- It reads what **File > Save As** makes, and the file that DebugView writes itself with `/l`. Letters
  such as `é` come out right in both PowerShell versions.
- **A log without any call gives a warning.** Other warnings say how many calls PSF could not write to the
  log (it cannot write every letter), that it could not write why calls failed, and that the text of two
  programs is on one line.
- **An app did not start after AutoFix** when its package had `FileRedirectionFixup`, another fixup, the
  manifest setting of `Set-MsixInstalledLocationVirtualization` and files for `C:\ProgramData`.
  `config.json` only had the name of each fixup DLL, so PSF searched the package for the second one. File
  redirection was active by then, and that made the search end in an error. `Add-MsixPsfV2` writes the
  path of the DLL now, as the documentation of PSF says. Run `Add-MsixPsfV2 -Fixups @()` once on a package
  that an older version made.
- **Findings for what Windows itself tries.** Notepad++ and WinSCP work fine as packages, but with the
  rules as they were, their log would have given 33 findings. It gives none now. These are left out, also
  in a Process Monitor capture that `Compare-MsixTrace` reads:
  - a file in `WindowsApps` that is not there, or that the app only reads
  - keys in `HKLM\SOFTWARE\Microsoft` and outside `HKLM\SOFTWARE`, unless the log of PSF shows that the app
    itself opened them. The log of the module names the keys that it left out.
  - a file in `System32`, when the log of PSF shows that the app gave the whole path
  - a program that does not start: that is no write
- `Compare-MsixTrace` counts a failed read and a failed write of the same file as two failures. It did so
  only for a Process Monitor capture.

### Added

- A finding for a file in a folder that is not in the package. A package cannot hold an empty folder, such
  as one for logs, and the manifest setting does not help there. `FileRedirectionFixup` for that folder
  does, so AutoFix adds it.
- A `WorkingDirectory` finding for a file that the app looks for without a folder. PSF starts an app in the
  root of its package.

### Changed

- `docs/fixup-Trace.md` has the steps from a trace to a fixed package, and shows what the log looks like.
  It no longer says to press Ctrl+E in DebugView: that stops the capture.

### Tests

- Calls from the real logs are in `MSIX.Tests/TraceFixup-DebugView.log`.

## v0.75.12 - 2026-12-23 — Certificates and private keys that stayed behind

### Fixed

- **`New-MsixSelfSignedCertificate` left a copy of every certificate in `Cert:\CurrentUser\CA`**, the
  store for intermediate certificates. Windows puts one there as soon as a certificate is made. It is
  removed now, also with `-KeepInStore`. Copies that older versions left stay there. They have no
  private key and nothing trusts them. This shows them:
  `Get-ChildItem Cert:\CurrentUser\CA | Where-Object Subject -eq '<publisher of the package>'`
- **`Invoke-MsixSigning -Signer SignerSignEx` left the private key of the `.pfx` file in the user's
  profile**, where any program of that user could sign with it. Since 0.74.0 it was deleted, but only on
  PowerShell 7 and only for an RSA key in a CNG provider. On Windows PowerShell 5.1 it always stayed. The
  certificate is removed together with its private key now. When it was in the user's store already, that
  one signs, and nothing is imported.
- **`Invoke-MsixSelfSign` and `Start-MsixSandbox -AutoSign` left the private key of their certificate
  there too**: `signtool /f` does that. They sign with `SignerSignEx` now, so the password of the
  `.pfx` file is no longer on a command line either.

### Changed

- With your own `.pfx` file and the default signer, `signtool.exe` itself still leaves a copy of the
  private key in the user's profile, when it is a CNG key (seen with Windows SDK 10.0.26100 and
  10.0.28000). The warning of `Invoke-MsixSigning` says so now.

### Tests

- Every test run left copies of its certificates too, and private keys. Tests remove both now
  (`Remove-MsixTestCertificate`), and a new test checks that they do.

## v0.75.11 - 2026-12-23 — App isolation, measured on running apps

Earlier versions only looked at the manifest. This time the packages were installed and started in
Windows Sandbox (Windows 11 24H2, build 26100), and the token of the running app decided.

### Fixed: `-Mode AppSilo`

- **An app that was isolated with `-Mode AppSilo` did not start.** Windows reads the `uap18` attributes
  only when `MaxVersionTested` is `10.0.26226.0` or higher, and the module set it to
  `10.0.26100.0`. The app then fell back to a plain AppContainer, and there it does not start with the
  default capability `isolatedWin32-promptForAccess` (0x80070057). It is raised to `10.0.26226.0`
  now: the silo is active, and Windows asks the user for files. Packages that 0.71.1 or later made
  with `-Mode AppSilo` have to be isolated again.
  This was also the reason that 0.71.0 did not isolate, not the entry point or `runFullTrust`, as
  the text of 0.71.1 says.
- **The app keeps its COM server, Explorer context menu and toast activation.** In a silo they are
  allowed, with `runFullTrust`. `-RemoveComServer` is no longer necessary there. To pack such an app,
  MakeAppx has to be the one of Windows SDK 10.0.26100 or later. The cmdlet warns for an older one.
- **The app itself can start its COM server from the silo.** Windows refuses that by default
  (0x80070005), also when the server is the app's own. The cmdlet sets
  `LaunchAndActivationPermission` on a server that has none: who could start it still can, and now
  also an isolated app with `runFullTrust`. Other isolated apps cannot.
- Network capabilities such as `internetClient` are a plain `<Capability>` in both modes now. In this
  mode it was `rescap:Capability`, which worked too.

### Fixed: both modes

- **MakeAppx refused many isolated packages (0x80080204)**: with a startup task, firewall rule, service,
  shell verb, AutoPlay handler, share target, app extension or full trust process, and with an alias that
  has the full-trust entry point. The same happened when `-AppId` isolated one of the apps, because the
  others lost the `runFullTrust` that they need. `runFullTrust` stays now when something needs it. The log
  says what, and that Windows then lets the app use the internet. In a plain AppContainer some of these
  are impossible. The cmdlet then stops and names them.
- **An alias or startup task of the app starts it isolated too.** What stays at full trust, such as a
  service or an alias for another program in a silo, is named in a warning.
- **`-RemoveComServer` left things behind that MakeAppx refuses**: toast activation, and preview and
  thumbnail handlers. With `-AppId` it now leaves the COM servers of the other apps and those on package
  level alone.
- **A program without relocation information is refused now.** Windows does not start it in an
  AppContainer (0x8007026F).
- **A package with a certificate in it (`windows.certificates`) is refused with an `isolatedWin32-*`
  capability**, and that includes the default of `-Mode AppSilo`. Windows does not install such a
  package (0x80073CF6). `-Capabilities @()` gives a silo in which Windows does not ask for files.
- UWP apps in the package stay as they are. They got the partial-trust entry point.
- **An app that starts through PSF runs isolated too.** The cmdlet said that it would not. Only the file
  redirection of PSF does not work: that fixup does not load in an AppContainer, and the cmdlet warns.
  For an app that writes in its own folder, `Set-MsixInstalledLocationVirtualization` works in both modes.

### Fixed: `Remove-MsixAppIsolation`

- It changes only the apps that are isolated, and their extensions. It used to give every app of the
  package the full-trust entry point, also a UWP app.
- New parameter `-MinVersion`, to undo the `MinVersion` that `-Mode AppSilo` raised.

### Fixed: `Test-MsixIsolation`, `Get-MsixIsolationCapability` and `Get-MsixIsolationAdvice`

- `Test-MsixIsolation` says what the process gets, not what the manifest asks for. It knows that
  `MaxVersionTested` decides, that `runFullTrust` does not switch the isolation off, and which packages
  Windows does not install or start. `Notes` is new, and for a running process `Mode` and `IsAppSilo`.
- `Get-MsixIsolationCapability` returns only capabilities that exist: the 13 "extended" names, such as
  `isolatedWin32-internetClient` and `isolatedWin32-fullFileSystemAccess`, are unknown to Windows and give
  an app nothing. `Add-MsixAppIsolation` warns for them. The network capabilities are in the list now, and
  `Mode` says where a capability works.
- `Get-MsixIsolationAdvice` suggests `internetClient` for the network in both modes, and in AppContainer
  mode no longer capabilities with which the app does not start. It says so when no capability helps.

### Changed

- **AutoFix with `-AddAppIsolation` isolates the app last, and leaves out only what does not work then.**
  It keeps the PSF of the package and adds the PSF fixups of the report, except file redirection. It took
  PSF out before, and added none. With `-IsolationMode AppSilo` it also keeps and adds COM servers,
  Explorer menus and shell handlers. In AppContainer mode it looks before its first change whether the
  app has something that is not possible there, and names it. A COM server on package level is not in
  the way any more. `-IsolationCapabilities @()` now gives a silo without any capability.
- The static analysis no longer says that PSF has to go before isolation. `IsolationBlockedByPsf` is now
  `IsolationLosesFileRedirection`, and only for a package that uses PSF's file redirection.
  `IsolationBlockedByComServer` names the app that has the COM server.
- `Add-MsixPackageCertificate` refuses a package whose app is isolated with an `isolatedWin32-*`
  capability: Windows would not install it.
- The help and `TEST-PLAN.md` describe the limits that were seen on build 26100. After a Yes for one
  file, Windows denies an app in a silo the other files in that folder, without asking. Once the user
  has answered a prompt, picked a file in the file dialog or opened one with the app, renaming and
  replacing files fails everywhere, also in its own package data. And an isolated app cannot print
  through GDI, except a 32-bit app in a silo with `isolatedWin32-print`.

## v0.75.10 - 2026-12-23 — Start scripts that can stop an app, and other smaller fixes

The review of 0.75.6 also turned up smaller problems, which 0.75.7 left open. This release fixes
them. Every change in the code has a test that fails on 0.75.9. What changed for the Package Support
Framework (PSF) and the AutoFix loop was also run in Windows Sandbox (build 26100), with PSF
v2026.07.01.

### Fixed: Package Support Framework

- **`-StopOnScriptError` did nothing.** The module wrote it where PSF does not read it, and PSF's
  launcher does not look at the exit code of a script. When a start script fails now, the app does
  not start and the user gets a message. The package gets a `StartingScriptWrapper.ps1` of the
  module for this, in place of PSF's. A package that has the setting already is corrected, with a
  warning, the next time PSF is added to it.
- **A start script does not run on a PC that allows no scripts**, the default of Windows clients:
  the app starts without it, and nobody gets a message. `New-MsixPsfStartScriptConfig` and
  `Add-MsixStandardScript` have `-ExecutionPolicy` now, which gives the scripts of the app a policy
  of their own. Without it nothing changes, but `Add-MsixPsfV2` warns.
- **A fixup of an accelerator went to every application**, also when the recipe has it for one
  program. A fixup can have a `process` now: a regular expression for the name of the program, as
  in PSF. That also reaches another program that the app starts. The package gets the PSF files of
  that program's architecture as well.
- **A 64-bit program could not start a 32-bit program of the same package, or the other way round**,
  when both get PSF: "file not found" (error 2). PSF starts such a program through `PsfRunDll32.exe`
  or `PsfRunDll64.exe`, and finds that file in the package root only. The module put it next to the
  app. It is in the root now, also for a package that has PSF already, the next time PSF is added.
- **On a PC without the Visual C++ runtime the app starts without its fixups**, and nobody gets a
  message: PSF's own files need that runtime. `Add-MsixPsfV2` warns when the package does not hold
  it. AutoFix with `-VcRuntimeSourceFolder` bundles it for PSF too, after the stages that add PSF.
- **`Add-MsixSplashScreen` never showed an image**: PSF has no splash screen. The cmdlet is
  obsolete, and so are `-SplashImagePath` and `-SplashAppId` of `Invoke-MsixAutoFix`. They change
  nothing and log a warning.

### Fixed: COM classes, capabilities and certificates

- **COM classes and shell extensions that only a 32-bit installer registers were not found.** They
  are under `Classes\WOW6432Node\CLSID` in the package's registry, and the scanners looked in
  another key. AutoFix declares them now. The declaration also makes a class work that is in a key
  where the app does not look, such as a 32-bit class in `Classes\CLSID` of an x64 package. A 32-bit
  shell handler works for a 64-bit program too: Windows loads it in a 32-bit process of its own.
- **The help of `Add-MsixComServerExtension` promised a class for other programs.** Windows does
  not let a program outside the package load a DLL from it: "access denied" (0x80070005). The help,
  the finding and the limitations say so now.
- **`Add-MsixCapability -Names webcam` gave a manifest that MakeAppx refuses.** `webcam`,
  `microphone`, `location` and eight others are device capabilities, with an element of their own.
  `-Namespace device` writes that element for any name.
- **`New-MsixSelfSignedCertificate` left the certificate with its private key in the user's store**
  every time. The private key is only in the `.pfx` file now, unless you add `-KeepInStore`. A copy
  of the certificate without it stays in `Cert:\CurrentUser\CA`, where Windows puts one.
- **Signing failed when the timestamp server missed one request.** It tries up to three times now.
  And when signtool only reports "An unexpected internal error has occurred", the message has the
  error code and what it means: no network connection (0x800708CA), or a certificate that is not
  the publisher's (0x8007000B).

### Fixed: AutoFix, plans and reports

- **`Invoke-MsixAutoFixLoop -CaptureTrace` traced the wrong package**: the version that was on the
  PC, not the one it had just changed. It installs the package of each pass, traces it and removes
  it again. It leaves an app alone that is on the PC already, and refuses `-SkipSigning`.
- **`-StopOn NoRegressions` hardly ever stopped the loop**: two traces of the same package had 173
  "new" failures. Process Monitor records the whole PC, and `Compare-MsixTrace` took a path in other
  upper and lower case for another path. Case makes no difference now, and the loop compares only
  the programs in the package: `-ProcessName` of `Compare-MsixTrace` and `Get-MsixProcMonFailure`
  takes several names. A trace in which the app did not run does not count, and the loop says so.
  The loop also ends when a pass has nothing new to apply, instead of tracing the same package again.
- **`New-MsixRemediationPlan` could not take the plan of AutoFix.** The stages of that plan have
  their commands as data now. `Invoke-MsixAutoFixFromAnalysis -DryRun`, a YAML file for review and
  `Invoke-MsixRemediationPlan` give the same package as AutoFix. Only the removal of a bundled
  runtime cannot be in such a file.
- **`Invoke-MsixAutoFixFromAnalysis` and `Invoke-MsixAutoFix` returned the objects of their steps
  as well**, such as that of the VC++ bundling. They return their own object only.
- **The Notepad++ playbook did not match a repackaged Notepad++**: it asked for the identity and the
  publisher of the vendor. It looks at the program now.
- **`Invoke-MsixBulkAnalysis -Resume` skipped packages that had failed.** They are analysed again,
  after the new ones, and keep one row each.
- **A bundled Python was offered for removal**, and nothing took its place: an app starts its
  private Python by path. It stays now.

### Fixed: other

- **A cmdlet that found nothing to change wrote no file at `-OutputPath`**, and the next step failed
  on it. This goes for every cmdlet that changes a package, and for
  `Invoke-MsixAutoFixFromAnalysis`. It copies the package there now, and signs the copy with `-Pfx`.
- **A registry DWORD of 0x80000000 or higher gave an error** in `New-MsixModificationPackage`.
- **`Compare-MsixPackage` listed `AppxBlockMap.xml` with every change**: the exclusions, also your own,
  did not work for files in the root of the package.
- **Process Monitor was not found where `Install-MsixProcMon` puts it.**
- **`Test-MsixDeployment` counted errors from up to five minutes before the test** as errors of the
  app. It starts at the moment of the install now, by the clock of the VM.
- **Examples in the help, the README, EXAMPLES.md and TEST-PLAN.md used parameters that do not
  exist.** They are corrected, and a test checks every example now.

### Changed

- `New-MsixSelfSignedCertificate` no longer leaves a certificate for signing without `-Pfx`. Pass
  its `PfxPath` and `PfxPassword` on, or add `-KeepInStore`.
- A stage in the plan of `Invoke-MsixAutoFixFromAnalysis` has `Steps` instead of `Action`.

## v0.75.9 - 2026-12-23 — Writes to fixed folders, and three settings that did nothing

Four errors turned up while the write access of 0.75.8 was measured. This release fixes them. The
packages that the module makes were run in Windows Sandbox.

### Fixed

- **A write to `C:\Program Files\<app>` or `C:\ProgramData\<app>` that fails** gave no finding, and
  AutoFix did nothing. The report names the folder now, from a trace and from a Process Monitor
  capture, and AutoFix adds PSF FileRedirection with that folder as base. Next to it, the app can
  still get the manifest setting for its own folder. "Path not found" counts as well as "access
  denied": it is the answer when the folder is only in the package. An app that looks for another
  program gets it too, so it only counts in a folder with the name of the app, of its publisher, or
  of a folder in the package. The log names the other folders. `ConvertFrom-MsixTraceToFinding` has
  a new parameter for those names, `-AppName`. Without it, only "access denied" counts there.
- **Reads, and other programs, in `C:\Program Files`.** From a Process Monitor capture, the report
  took every denied call there for a write of the app. Now a denied read gives no finding, and a
  program that is not in the package only counts in a folder with a name from the package.
  `Compare-MsixTrace` tells reading a file from writing it too. It counts denied writes in these
  folders now, of every program unless you give `-ProcessName`.
- **A key under HKLM that is not there.** `ConvertFrom-MsixTraceToFinding` took every failed call
  under HKLM for a write, also when the app only looked for a key, and AutoFix added PSF. Now only
  a denied call counts. PSF adds no keys, so it does not help with the others.
- **`New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative`** wrote a rule that PSF does not
  read. `config.json` now has the name that PSF uses for the folder, such as `VFS/Personal` for
  Documents. A folder that PSF does not know is an error. For a package that an older version made,
  run `Add-MsixPsfV2 -Fixups @()` once. The rule starts to work then, so test the app again.
- **Rules for a folder outside the package that did nothing.** PSF only follows them in a package with
  a `VFS` folder, and in a 32-bit program it has another name for `C:\Program Files`. `Add-MsixPsfV2`
  takes care of both. It adds the folder with a small text file (`VFS\psf.txt`), which
  `Remove-MsixPsf` removes again, and a second rule with the other name.
- **`Set-MsixRegistryWriteVirtualization -ExcludedKeys`** gave a package that MakeAppx refuses
  (C00CE015), or whose list Windows ignores. The key is the text of its element now, and
  `MaxVersionTested` becomes at least 10.0.20348.0.
- The documentation said that PSF `RegLegacyFixups` helps when a key is not there. It does not.

### Measured

Windows Sandbox (build 26100), with packages that AutoFix and `Add-MsixPsfV2` made, a 64-bit and a
32-bit test program, and users with and without administrator rights:

| The app writes in | Without a rule | With the rule |
|---|---|---|
| `C:\Program Files\<app>`, also `(x86)` and `Common Files` | path not found | works |
| `C:\ProgramData\<app>`, when the package holds that folder | path not found | works |
| Documents and the desktop (`knownFolderRelative`) | works, in the real folder | works, in the private folder of the package |

The files are still there when the app starts again. A rule with `-PathType packageDriveRelative` does
nothing in PSF v2026.07.01. The help says what to use instead.

With `-ExcludedKeys`, only the keys in the list are in the user's real HKCU. In a package with
`MaxVersionTested` 10.0.19041.0, Windows 11 ignored the list, and all keys were there.

## v0.75.8 - 2026-12-22 — The setting that lets an app write in its own folder

Windows does not let a packaged app write next to its own program. For that, the compatibility
report advised `Set-MsixFileSystemWriteVirtualization`, and AutoFix applied it. The write still
fails with it: that setting only decides where writes to AppData go. The one that works is
`Set-MsixInstalledLocationVirtualization`. The report and AutoFix use it now, and the help and the
documentation that gave the old advice are corrected.

### Fixed: the report and AutoFix

- **Files that look writable, such as logs and settings next to the program**: the finding, the
  printed commands and AutoFix name `Set-MsixInstalledLocationVirtualization`. A package that has it
  no longer gets the finding. A package that only has the AppData setting does.
- **A denied write in a trace or a Process Monitor capture.** The report suggested the setting that
  does not help, also for a file that the app only looked for, and AutoFix did nothing with it. A
  denied write in the package's own folder leads to the setting that works now, unless the package
  has it already. PSF FileRedirection is suggested next to it, for the folder where the write was
  denied.
- **A denied write got lost in a trace** when the app had looked for the same file before, or was
  denied a file with that name in another folder. `ConvertFrom-MsixTraceToFinding` kept only the
  first row of each file name.
- **Plugin, theme and language folders.** AutoFix opened up AppData and added PSF. The app could
  then save a plugin, but not load it when it is a DLL. The manifest setting does both, without
  PSF, also for an isolated app: with `-AddAppIsolation`, AutoFix skipped these folders. The command
  in the finding named the folder in `-ExcludedDirectories`, which only takes AppData folders.
- **HKLM.** The report suggested `Set-MsixRegistryWriteVirtualization`, which is about HKCU. No
  manifest setting makes HKLM writable, so the report only suggests PSF `RegLegacyFixups`.
- **`-PreferManifestOverPsf $false`** left files that look writable without any fix. Use it for a
  package that must also work on Windows 10 before 2004 (build 19041): the app then writes in its
  own folder through PSF FileRedirection.
- **`New-MsixPsfFileRedirectionConfig -Base ''`** was refused. A program in the package root needs it.
  It stands for the whole package except `VFS`: to PSF, every path on the PC is a path under `VFS`,
  and it would also redirect what the user saves in, say, Documents.
- The Notepad++ playbook uses the setting that works.

### Measured

Windows Sandbox (build 26100), a test program that writes as a user without administrator rights:

| | Its own folder | A DLL it saves there | `C:\Program Files\<app>`, `C:\ProgramData\<app>` |
|---|---|---|---|
| No setting, or `Set-MsixFileSystemWriteVirtualization` | access denied | - | fails |
| `Set-MsixInstalledLocationVirtualization` | works | loads | fails |
| PSF FileRedirectionFixup for that folder | works | does not load | works |

With PSF, a program that is not under `VFS` in the package cannot write in a folder that it makes
itself.

With `Set-MsixInstalledLocationVirtualization`, what the app writes in `%APPDATA%` goes to the user's
real folder instead of a private copy: other programs see it, and it stays behind when the package
is removed. `%LOCALAPPDATA%` stays private. (`Set-MsixFileSystemWriteVirtualization`, which AutoFix
applied before, does this to both.) After an update that adds the setting, the app still finds its
private files.

An isolated app (AppContainer or AppSilo) can write in its own folder with the setting, and not
without it.

### Changed

- The finding `ManifestFix:FileSystemWriteVirtualization` is called
  `ManifestFix:InstalledLocationVirtualization` now, and so is its SARIF rule. AutoFix does not know
  the old name: make a report from an older version again.
- AutoFix has one stage for all of this, `InstalledLocationVirtualization`. The stages
  `FileSystemWriteVirtualization` and `RegistryWriteVirtualization` are gone, and `PluginDirectory`
  is only there for PSF (`-LegacyPluginFix` or `-PreferManifestOverPsf $false`).
- The suggested PSF FileRedirection covers every file in the folder (`.*`), not only `.log`, `.tmp`
  and `.cache`.

## v0.75.7 - 2026-12-22 — Bug fixes from a review of the whole module

A review of 0.75.6 found 25 bugs. This release fixes them, and the related ones that turned up
along the way. Each of the 25 has a test that fails on 0.75.6, most of them on a real package.
The PSF, COM, nested-package, bundle and Process Monitor fixes were also run in Windows Sandbox.

### Fixed: signing, Windows PowerShell 5.1 and previews

- **No cmdlet could sign with a certificate from the certificate store.** Without `-Pfx` and
  `-SkipSigning` every package change was unpacked, made and repacked, and then failed on "Cannot
  bind argument to parameter 'Pfx' because it is an empty string". Now the certificate that has
  the package's publisher as its subject signs it. `-PfxPassword` without `-Pfx` is an error:
  `-Pfx` most likely got an unset variable then.
- **`Invoke-MsixSigning` without `-Pfx` took the wrong certificate** when the store holds more
  than one. `signtool` chose the one that is valid longest, and Windows only accepts the one of the
  package's publisher: "An unexpected internal error has occurred". The module looks that one up
  now, first in the user's store and then in the computer's.
- **`Add-MsixCapability` and `Update-MsixPackageVersion` failed on Windows PowerShell 5.1** unless
  `-Namespace` or `-NewVersion` was given: "The attribute cannot be added because variable
  Namespace with value  would no longer be valid". The AutoFix stage that removes a bundled
  runtime was built the same way.
- **Every `-WhatIf` run left the unpacked package in the TEMP folder**, because the clean-up
  followed `-WhatIf` too.

### Fixed: Package Support Framework

- **Only the first application of a package got PSF.** The others started without any fixup. Now
  every application gets the launcher, except the Chromium-based ones, which do not work with
  PSF. When the programs are in different folders, the PSF files go to the package root.
- **A 64-bit program outside a folder with `x64` in its name got the 32-bit PSF files**, so no
  fixup could load in it. The program itself decides now, not its path.
- **The settings of `EnvVarFixup`, `DynamicLibraryFixup` and `RegLegacyFixups` were written in a
  form that PSF does not read.** PSF then loads none of the program's fixups, also not the others.
  `Add-MsixPsfV2` and `New-MsixPsfConfig` write PSF's own form now. The builder cmdlets take the
  same parameters as before, and registry patterns such as `SOFTWARE\Contoso\*` become the
  expression that PSF wants. A package with the old form is corrected, with a warning, the next
  time PSF is added to it: `Add-MsixPsfV2 -Fixups @()` is enough.
- **A second `Add-MsixPsfV2` broke or lost settings.** With the program in the package root the
  launcher started itself. In any package `-AppOptions`, `-WorkingDirectory` and new settings for
  a fixup that was already there were ignored. They are merged now.
- **`-AppOptions` dropped the launcher settings it did not know.** One of them,
  `scriptExecutionMode`, decides whether a start script runs at all on a PC with the default
  execution policy, which allows no scripts. They are written to `config.json` now.
- **`Remove-MsixPsf` could leave an app that no longer starts**, when the app has a `config.json`
  of its own. It took the first one in the package, could not restore the program, and removed
  PSF anyway. It reads the launcher's `config.json` now, and stops without a change when it
  cannot restore every application. `Add-MsixSplashScreen` picked the wrong file in the same way.
- **`Add-MsixPsfV2 -WhatIf` ended in "PSF config not found"** instead of a preview.
- **`Install-MsixPsfBinary` could install PSF's debug build**, whose files need the debug runtime
  that comes with Visual Studio. It skips that download now.

### Fixed: manifest changes

- **A capability could not be added next to a `DeviceCapability`** such as `microphone`: the new
  element came last, and MakeAppx rejects that order. Every cmdlet that adds a capability now
  puts it in its place.
- **Changes that need a new namespace failed when the manifest has no `IgnorableNamespaces`**,
  which is optional.
- **`Add-MsixComServerExtension` wrote an entry that Windows does not know.** MakeAppx refused it
  for a package with a `MaxVersionTested` of build 20348 or later, and with a lower one the class
  was never registered. The entry follows the schema now, only accepts a `.dll`, and raises
  `MaxVersionTested` to 20348, the first build that knows it.

### Fixed: AutoFix, scanners and reports

- **`Invoke-MsixAutoFixLoop` hung and took gigabytes of memory** as soon as there was something to
  fix: it turned the script blocks of the plan into JSON. `-StopOn NoNewFixes` never stopped it,
  and `-DryRun` failed when `-OutputPath` was given.
- **`-DeduplicateBundledRuntime` deleted the app's own files** when the app is self-contained: its
  programs share a folder with the .NET or Python runtime. Such a runtime stays now, with a
  warning.
- **A leftover uninstaller turned off file system write virtualization** for the whole app. It no
  longer counts as proof that the app writes to its own folder.
- **With two or more nested packages none was merged.** Each one is now, and a package without a
  shell extension, such as a bundle or a framework, is left alone.
- **COM servers in captured packages were never found**: their path has a token such as
  `[{ProgramFilesX64}]`, which this scanner did not know.
- **`Get-MsixCompatibilityReport` kept one suggested fix of each kind**, and AutoFix applied only
  that one.
- **`Invoke-MsixAutoFix` with only `-PsfAppOptions` failed**, and so did a pipeline whose `PSF`
  part has no `Fixups`.
- **`Compare-MsixTrace -ProcessName` hid every failure in a text trace.** Such a trace holds no
  process names, so the filter is not applied to it, with a warning.
- **`Invoke-MsixProcMonCapture` recorded `cmd.exe` instead of the app**, and
  `Get-MsixProcMonFailure` could not read any capture: Process Monitor stopped before it wrote
  the export. The capture now starts the app itself, when Process Monitor is ready.

### Fixed: nested packages, plans, playbooks and bundles

- **`Import-MsixSparseShellExtension` renamed files**: a package stores `My File.dll` as
  `My%20File.dll`, and the merged file kept that name. It also left out the shell extension that
  a sparse package declares inside its application, as Notepad++ and VS Code do.
- **`Invoke-MsixRemediationPlan` failed at the first step of every plan**, and an exported plan
  with arguments could not be imported again.
- **A playbook could start any program**, although it is meant to hold only package changes. See
  Changed.
- **`Invoke-MsixBundleOperation` gave the bundle a version made from today's date.** It keeps its
  version now, follows the packages when the operation raises theirs, or takes `-BundleVersion`.

### Measured

Windows Sandbox (build 26100) with small test programs that report what they can do, PSF from
TMurgent, and the same packages made by 0.75.6 and 0.75.7:

- **A 64-bit and a 32-bit program in one package, with four fixups**: with 0.75.6 the 64-bit one
  ran without any PSF file and the other one was not wrapped. With 0.75.7 all four fixups load and
  work in both. A package that 0.75.6 made works after `Add-MsixPsfV2 -Fixups @()` of 0.75.7.
- **PSF's release build needs the VC++ runtime.** Without it the app starts, but no fixup loads.
  Run `Add-MsixVcRuntimeBundle` after `Add-MsixPsfV2`.
- **COM**: the class of `Add-MsixComServerExtension` can be created inside the app now. Before, it
  was not registered (`0x80040154`). The same goes for Notepad++'s own `NppShell.msix`, merged
  with `Import-MsixSparseShellExtension`.
- **Bundles**: Windows compares the versions of the packages in a bundle, not of the bundle. The
  vendor's next bundle installed over a changed one with either version.
- **Process Monitor**: the capture of an app that may not write to its own folder holds that
  failure, and `Get-MsixProcMonFailure` returns it.

### Changed

- **Playbooks and remediation plans** are read as data. A step can only be one of the module's
  package-changing cmdlets, and it cannot set the package, the output file or the certificate. All
  steps are checked before the first one runs.
- **Plans that an older version exported with step arguments must be exported again.** A line that
  the reader does not understand is an error now, not skipped. Without `-Pfx` a plan signs from
  the certificate store.
- `Expand-MsixBundle`, `New-MsixBundle` and `Invoke-MsixBundleOperation` were defined twice. The
  copies that never ran are gone.
- CI runs the tests on real packages on Windows PowerShell 5.1 as well.

## v0.75.6 - 2026-11-28 — VC++ runtime bundling: the whole redistributable, helper programs, the runtime's own imports

Three gaps that 0.75.5's real import tables made visible in the top-500 WinGet sweep.

### Fixed: redistributable DLLs that packages import were not on the known list

`Get-MsixVcRuntimeReference` knew nine release names. An import of any other DLL of the Visual
C++ 2015-2026 redistributable was never reported, so `Add-MsixVcRuntimeBundle` never bundled it:

- TortoiseGit's `TortoiseGitProc.exe` and `TortoiseGitBlame.exe` import `MSVCP140_ATOMIC_WAIT.dll`.
- Paint.NET's `DdsFileTypePlusIO_x64.dll` imports `VCOMP140.DLL`. Paint.NET ships its own
  `vcomp140.dll` next to `paintdotnet.exe`, which now counts as bundled.

The known list now covers the whole redistributable:

- **CRT**: `msvcp140_atomic_wait.dll`, `msvcp140_codecvt_ids.dll`, `vcruntime140_threads.dll` and
  `vccorlib140.dll` are new, next to `msvcp140`, `msvcp140_1`, `msvcp140_2`, `vcruntime140`,
  `vcruntime140_1` and `concrt140`.
- **MFC**: `mfcm140.dll` and `mfcm140u.dll` are new, next to `mfc140` and `mfc140u`.
- **OpenMP** `vcomp140.dll` and **C++ AMP** `vcamp140.dll` are new.
- **Their debug names** (`msvcp140d_atomic_wait.dll`, `msvcp140d_codecvt_ids.dll`,
  `vcruntime140_threadsd.dll`, `vccorlib140d.dll`, `mfcm140d.dll`, `mfcm140ud.dll`,
  `vcomp140d.dll`, `vcamp140d.dll`) are reported and never bundled, like the rest of the debug CRT.

The source folder must hold every DLL a package imports: a missing one still fails the call
(#153). The MFC, OpenMP and AMP DLLs live in their own Redist folders (`Microsoft.VC14x.MFC`,
`.OpenMP`, `.CXXAMP`), so point `-SourceFolder` at the Redist `<version>\<arch>` folder instead
of `Microsoft.VC14x.CRT`. The MFC folder exists only when Visual Studio's MFC component is
installed. The language DLLs (`mfc140enu.dll`, ...) are loaded at run time, not imported, so
they are not on the list.

### Fixed: helper programs in other folders got no runtime

The package-architecture runtime went only next to the first application executable. Windows
looks for a program's DLLs next to the program, so every importing `.exe` in another folder
still needed the VC++ redistributable on the device: Erlang/OTP's `lib\os_mon\priv\bin\*.exe`,
`Install.exe` and `lib\erl_interface\bin\erl_call.exe`, for example.

- **Every other folder with a program that misses part of its runtime gets its own copy**: the
  DLLs that the folder's own `.exe` and `.dll` files import. The first executable's folder still
  gets every DLL its programs or any DLL of the package miss. A DLL that only a helper program
  imports goes next to that helper alone: a helper that uses MFC no longer puts a 5.6 MB
  `mfc140u.dll` next to a main program that does not.
- The conflict rules are unchanged: a folder where a file of another architecture needs one of
  the DLLs is skipped as a whole, with a warning that names the files left relying on the
  redistributable. Existing files are never overwritten.
- **`Get-MsixVcRuntimeReference` counts a copy for a program only where Windows looks for it**:
  in the program's own folder, or in the package's VFS system folder of its architecture
  (`VFS\SystemX64` is System32 for an x64 program, `VFS\SystemX86` is SysWOW64 for an x86 one),
  where a converter puts a captured VC++ redistributable. A helper program is reported even when
  the first executable's folder has the DLL, so running the bundle again on a package bundled by
  0.75.5 adds the helper copies. A DLL's import is still served by a copy anywhere in the
  package, because the program that loads the DLL is not known.
- This also fixes a wrong "satisfied" for a program whose package holds the DLL only in some
  other folder. Tableau Desktop's `tableau.exe` counted the private copies of its bundled Java
  runtime (`bin\jre\bin\msvcp140.dll`, `vcruntime140.dll`), so 0.75.5 would have bundled
  `msvcp140_1.dll` and `concrt140.dll` next to it without the `msvcp140.dll` they need.

### Fixed: the runtime's own imports were not bundled

The redistributable DLLs import each other. x64 `msvcp140.dll`, `concrt140.dll` and
`mfc140u.dll` import `vcruntime140_1.dll`, `mfcm140u.dll` imports `mfc140u.dll`, and
`vcamp140.dll` imports `concrt140.dll`. A program that imports only the first DLL got a bundle
that cannot load on a device without the redistributable. An x64 program built with Visual
Studio 2017 imports `MSVCP140.dll` and `VCRUNTIME140.dll` but not `VCRUNTIME140_1.dll`, which the
current `msvcp140.dll` needs.

- **`Add-MsixVcRuntimeBundle` reads the import tables of the DLLs in `-SourceFolder`** and copies
  each DLL's runtime dependencies into the same folder. A dependency the source folder lacks
  fails the call like any other missing DLL (#153).
- Dependencies count for the conflict rules too. A file of another architecture that needs
  `vcruntime140.dll` only through its `msvcp140.dll` still keeps a wrong-architecture
  `vcruntime140.dll` out of its folder.

### Measured

The bundling decision (analysis and copy plan, no repack) on the 111 raw top-500 sweep packages
still on disk, 0.75.5 with the redist folder it had against 0.75.6 with MFC, OpenMP and C++ AMP
added to that folder:

- 13 packages change. 79 miss nothing, in both.
- **TortoiseGit and Tableau Desktop bundle now.** Both failed on `mfc140u.dll`. TortoiseGit also
  gets `msvcp140_atomic_wait.dll`, Tableau the `msvcp140.dll` and `vcruntime140.dll` above.
- **Helper-program folders get their own copy** in Erlang/OTP (3 folders), FreeCAD (`lib\qt6`,
  `lib\qt6\bin`), Tableau (`bin\yaxcat`), Cursor, Electrum, THS, RStudio, PostgreSQL 11 and
  OpenSSL's test programs. Cursor's runtime moves from its Electron main folder, which imports
  none of it, to the helper that does.
- **The runtime chain** adds `vcruntime140.dll` next to a bundled DLL that needs it: Eraser
  (x64, next to `vcruntime140_1.dll`) and VS Code Insiders' x86 shell extension (next to
  `msvcp140.dll`).
- Power Automate Desktop's x64 ffmpeg gets `msvcp140_atomic_wait.dll`. Paint.NET is unchanged:
  it ships its own `vcomp140.dll`.
- 8 packages failed on a Visual C++ 2010 or 2013 DLL that the redist folder did not hold
  (`msvcr100.dll`, `msvcr120.dll`, `msvcp120.dll`). The module already knew those names. With
  `msvcr100`/`msvcp100` (VC++ 2010 SP1, 10.0.40219.325) and `msvcr120`/`msvcp120` (VC++ 2013,
  12.0.40664) added to the folder, all 8 bundle: Adobe Reader, GOM Player, HeidiSQL, mRemoteNG,
  OpenBoard, OpenShot, RStudio and PostgreSQL 11. None of the 111 fails on a missing DLL now;
  TablePlus still stops on its arm64 main executable.

### Changed

- The `VcRuntime` finding reads "References VC runtime DLLs that are not bundled where the
  importing programs look for them".
- The `-SourceFolder` help and `EXAMPLES.md` section 10 point at the Redist `<version>\<arch>`
  folder. They also say that the Visual C++ 2010-2013 DLLs come from Microsoft's older
  redistributables, which no Visual Studio Redist folder holds.

## v0.75.5 - 2026-11-28 — VC++ runtime bundling: real import tables, the debug CRT, per-program architecture

Three bugs the top-500 WinGet sweep found in `Get-MsixVcRuntimeReference` and
`Add-MsixVcRuntimeBundle`.

### Fixed: imports past the first 8 MB of a file were never seen

`_GetPeImports` string-scanned only the first 8 MB of each `.exe`/`.dll` for the known VC runtime
names. Plex's 37 MB `PlexMediaServer.dll` names `CONCRT140.dll` at 33.3 MB, so `concrt140.dll`
was never reported or bundled, and Plex stopped at "The code execution cannot proceed because
CONCRT140.dll was not found". Erlang/OTP's 18 MB `wxe_driver.dll` was missed the same way.

- **The import table (data directory 1) and the delay-import table (13) are read** through the
  section headers. Only the headers, the descriptors and the DLL name strings are read, so the
  cost no longer grows with the file: about a second for Plex's 110 PE files.
- PE32 and PE32+ both, including old VC6-style delay descriptors that hold a VA instead of an RVA.
- **A file without a readable import table** (no MZ/PE signature, an unknown optional header, a
  directory outside the file) is scanned whole, in 4 MB blocks with an overlap, instead of only
  its first 8 MB.
- **A name that is only text in a file no longer counts.** The string scan reported
  `ucrtbase.dll` for `System.Private.CoreLib.dll` (Paint.NET), Electrum's PyInstaller executables,
  TortoiseGit's `gitdll.dll` and FileSeek. No redist folder holds `ucrtbase.dll`, so each of those
  bundles aborted. In the packages checked, every such abort came from text, not from an import.

### Fixed: a debug CRT reference aborted the whole bundle

Erlang/OTP ships a debug emulator, `erts-17.1.2\bin\beam.debug.smp.dll`, that imports
`ucrtbased.dll`, `vcruntime140d.dll`, `msvcp140d.dll` and `vcruntime140_1d.dll`. No redist folder
holds those, so `Add-MsixVcRuntimeBundle` threw "Only 3 of 7 VC runtime DLL(s) were found ...
Packing now would ship a package that still fails at launch". The post-process then retried
without bundling, and `erl.exe` failed at launch with "VCRUNTIME140.dll was not found".

- **The debug CRT is never bundled**: it is not redistributable (only a Visual Studio install
  provides it). One warning names the debug DLLs and the files that import them:
  `Debug VC++ runtime not bundled: msvcp140d.dll, ucrtbased.dll, vcruntime140_1d.dll,
  vcruntime140d.dll. ... beam.debug.smp.dll.`
- The release DLLs are bundled as usual. When only debug DLLs are missing, the package is left
  unchanged. `-Names` skips debug CRT names with the same warning.
- **A release DLL that `-SourceFolder` lacks still fails the call**, as #153 requires: a complete
  redist folder would fix it. The message now names the architecture
  (`Missing: msvcp140.dll (x64)`).

### Fixed: DLLs were picked by the package architecture, not the importing program's

The architecture came from the first application executable and was used for every DLL. An x86
package with x64 programs asked the source folder for an x86 `vcruntime140_1.dll`, which does
not exist (it is x64 and arm64 only), and threw: Python Launcher, and an IPEVO Visualizer build
whose first executable was x86. Each import now keeps the architecture of the file that imports
it.

- **The package architecture** (`-Architecture`, or the first executable's): every DLL its
  programs miss goes next to the first executable, as before.
- **Another architecture**: next to that architecture's importing programs (their `.exe`
  folders, or their DLL folders when no `.exe` of that architecture imports the runtime).
- **A folder never gets a DLL whose name a program of another architecture imports or holds
  there.** A wrong-architecture DLL next to a program can stop it from starting even where the
  VC++ redistributable is installed. That architecture's copies for that folder are skipped as a
  whole, so no program gets half a runtime. Only the folder of the first executable gets the
  package architecture anyway: the main program comes first.
- Existing files are never overwritten. arm64 importers are reported, not bundled (bundling
  supports x86 and x64).
- Each gap is a warning that names the files left relying on the VC++ redistributable.

### Changed

- `Get-MsixVcRuntimeReference` returns `Imports` (one row per DLL and importing file: `Name`,
  `File`, `Architecture`, `IsExecutable`), `MissingImports` and `MissingDebug`. `Missing` counts
  a bundled DLL only for programs of its own architecture. `PackagePath` is now filled (it read a
  variable the function never set).
- `Add-MsixVcRuntimeBundle` returns `Copied` (`Name`, `Architecture`, `Folder` per copy) and
  `Warnings` besides `PackagePath`, `Bundled` and `Architecture`, and logs where each DLL went.
  Its scan uses the workspace it already unpacked instead of unpacking the package a second time.
- `EXAMPLES.md` section 10 passed `-VcRedistRoot`, which `Add-MsixVcRuntimeBundle` has never had.
  It uses `-SourceFolder` now and shows the new output.

## v0.75.4 - 2026-11-26 — Auto-fix: one repack per stage, and manifests MakeAppx accepts

Bugs a local compatibility sweep found in `Invoke-MsixAutoFixFromAnalysis` and the scanners
behind it.

### Fixed: the shell-handler stage repacked the whole package once per file type

Stage `AddShellHandlerExtensions` called `Add-MsixShellHandlerExtension` once per entry,
one file type each, and every call unpacked and repacked the whole package: about 30 s for
a 40 MB package. K-Lite Codec Pack declares 83 thumbnail and property handlers, so its
post-process ran for more than 40 minutes and was killed.

- **`Add-MsixShellHandlerExtension -Handlers`** declares many handlers in one manifest
  mutation, so one unpack and one repack. Each entry takes the single-handler parameters
  (`Kind`, `Clsid`, `Dll`, `FileTypes`, optional `FtaName` / `DisplayName`) with the same
  rules and defaults. The entries `Get-MsixShellHandlerEntry` emits (`VfsDllPath`,
  `FileType`) work as they are. Every entry is validated before the package is touched.
- **The stage uses it.** The manifest is the one the per-entry calls produced: the same FTA
  names and the same elements. An entry the cmdlet would reject (for example a `.c++` file
  type) is now skipped with a warning instead of failing every other handler with it.
- **The same pattern in two more stages.** `AddPackagedServices` now makes one
  `Add-MsixService -Services` call, and `DeclarePackageCertificates` makes one
  `Add-MsixPackageCertificate` call (`-CertificatePath` takes several paths).
- **Left as they are**:
  - `AddLegacyContextMenu`, which handles a few entries at most (one per shell target);
  - `ImportSparseShellExtension`, which runs once per nested package;
  - the stages that make two repacks (`PluginDirectory`, `DeduplicateBundledRuntime`).

### Fixed: a file type with a thumbnail and a property handler made the manifest invalid

Each handler kind got its own FTA, so a file type with two handlers was declared twice.
MakeAppx rejects that: `'.mkv' is a duplicate key for the unique Identity Constraint
'Extension_FileType'`. A file type may be declared once per package, across all
Applications, while one FTA may carry a thumbnail, a property and a preview handler
together. K-Lite has 19 such file types, so it could not have packed even without the time
limit.

- The second handler now joins the FTA that already declares the type. Without such an
  overlap nothing changes.
- If that FTA also declares other file types, the handler is skipped with a warning.
  Joining it would apply the handler to those types too.
- File types within one handler are de-duplicated case-insensitively.

### Fixed: removal stages left the manifest pointing at removed files

`RemoveUpdaters` deleted a captured Chrome's `GoogleUpdater\...\updater.exe` and
`Update\GoogleUpdate.exe`, but kept the two `desktop6` `windows.service` extensions that
start `updater.exe`. MakeAppx then refused the package with
`0x80080204 - The specified package format is not valid: The package manifest is not valid`.

Every stage that strips files now goes through one helper, `_MsixRemoveWorkspaceFile`:
`Remove-MsixUninstallerArtifact`, `Remove-MsixUpdaterArtifact`, `Remove-MsixDesktopShortcut`,
`Remove-MsixPsf` and the bundled-runtime strip of `DeduplicateBundledRuntime`.

- **Declarations that name a removed file are removed with it**, and each removal is logged:
  - Extensions with that `Executable`: services, `uap3`/`uap5` AppExecutionAlias, startup
    tasks, protocols, file type associations and so on;
  - `com:ExeServer`, a `SurrogateServer` class, a `com4` `InProcessServer` or `ProxyStub`,
    and a TypeLib path;
  - a `desktop2` `FirewallRules` block;
  - a `uap6` `LoaderSearchPathEntry` whose folder the removal emptied.
- **What depends on a removed COM class goes too**: context-menu verbs,
  preview/property/thumbnail handlers, ProgIds and the toast activator. MakeAppx requires
  every handler `Clsid` to resolve to a declared class. Containers left empty (`ComServer`,
  the Extension, an empty `Extensions`) are removed, so the manifest stays schema-valid.
- **Never removed**: an `<Application>`. If an Application's own `Executable` matches a
  removal pattern, the file is kept and a warning is logged. Files the manifest cannot lose
  a reference to are kept the same way: visual assets and logos, shortcut icons, fonts and
  CustomInstall files. Package-format files (`AppxManifest.xml`, `AppxBlockMap.xml`,
  `AppxSignature.p7x`, `[Content_Types].xml`, `AppxMetadata\`) are never deleted.
- **Folders a removal empties are removed.** MakeAppx packs no empty folders anyway.
- **The results** of the `Remove-*` mutators gain `FilesKept` and `ManifestElementsRemoved`
  when there were any.
- **`AddPackagedServices` skips a service whose executable is no longer in the package.**
  `RemoveUpdaters` runs first and removes, for example, `maintenanceservice.exe` or
  `GoogleUpdate.exe`, so declaring their services would recreate the same failure.
- **`Remove-MsixPsf`** points an Application's extensions that named its PSF launcher (an
  alias or protocol) at the restored executable, so they keep working once the launcher
  is deleted.

### Fixed: Applications that share an executable got the same AppExecutionAlias

The converter now declares one Application per Start-menu shortcut. Java's "Configure Java"
and "About Java" both run `javacpl.exe`, and Python's "Python 3.13" and "Module Docs" both run
`python.exe`, each with its own `uap10:Parameters`. That is valid MSIX. The `AddAliases` stage
gave each of them the alias named after the executable, though, and MakeAppx failed:
`'javacpl.exe' is a duplicate key for the unique Identity Constraint ...Extension_AppEx...`.

- **`Add-MsixAlias`** never declares an alias name the package already has (on any
  Application, in any `uap3`/`uap5` alias), nor one it added earlier in the same call. When
  several Applications share an executable, the name goes to one of them: the one without
  `uap10:Parameters`, else the first. The others are logged.
- **`Get-MsixAliasCandidate`** returns one candidate per alias name, not one per
  Application, picked the same way and passing over Applications that already have an
  alias. A new `SharedWith` property lists the other Application Ids. `AlreadyHasAlias` is
  also `$true` when another Application already declares that name.

### Fixed: registry folder tokens mapped to VFS folders MSIX does not have

The scanners translate the folder tokens in `Registry.dat` values to package paths. Five of
them went to folders that MSIX does not have:

| Token | Old mapping | Canonical folder |
|---|---|---|
| `[{ProgramFilesX86}]` | `VFS\ProgramFiles(x86)` | `VFS\ProgramFilesX86` |
| `[{SystemX86}]` | `VFS\System` | `VFS\SystemX86` |
| `[{CommonAppData}]` | `VFS\ProgramData` | `VFS\Common AppData` |
| `[{AppData}]` | `VFS\AppData\Roaming` | `VFS\AppData` |
| `[{LocalAppData}]` | `VFS\AppData\Local` | `VFS\Local AppData` |

The mapped path was also returned when no file was there. Every declaration built from it
named a file that was not in the package. K-Lite Codec Pack's 83 thumbnail and property
handlers pointed at `VFS\ProgramFiles(x86)\K-Lite Codec Pack\Icaros\...`, while the payload
is under `VFS\ProgramFilesX86\`. MakeAppx does not check COM class paths, so the package
packed with handlers that could not load.

- **Tokens resolve to the canonical MSIX VFS folders.** These are the names the converter
  writes:
  - `ProgramFilesX64`, `ProgramFilesX86`, `ProgramFilesCommonX64`, `ProgramFilesCommonX86`;
  - `SystemX64`, `SystemX86`, `Windows`, `Fonts`;
  - `Common AppData`, `AppData`, `Local AppData`, `LocalAppDataLow`;
  - the other folders PSF's MFR fixup lists.

  Older spellings (`ProgramFiles6432`, `System`, `CommonAppData`, `LocalAppData`) map to the
  same folders. `[{AppVPackageRoot}]` maps to the package root.
- **Absolute paths:**
  - environment variables are expanded;
  - Common Files, SysWOW64, Fonts, ProgramData and the AppData folders now map too;
  - the longest matching host folder is tried first, then its parent VFS folder;
  - the 64-bit folders also map correctly from a 32-bit host process.
- **One table.** The service, COM, shell-handler and context-menu scanners all use it, and
  so does `Add-MsixLegacyContextMenu` for a raw token path.
- **A path that maps but is not in the package now maps to nothing.** The entry is then not
  auto-fixable, and `AddShellHandlerExtensions`, `AddLegacyContextMenu` and
  `AddPackagedServices` skip it with a warning instead of declaring it. The shell-handler
  finding keeps such entries in a new `UnresolvedShellHandlerEntries` property.
- **The shell-handler, context-menu, COM and service stages re-check each file** against the
  package they are about to change. A file an earlier stage removed is skipped with a
  warning too.

### Fixed: the alias of a PSF-launched app was named after its Application Id

PSF injection (`PluginDirectory`) runs before `AddAliases`. `Add-MsixAlias` could not see
the payload, so it named the alias after the Id: Python's IDLE got
`python.a3.a13.a17.a64.bit.exe` instead of `pythonw.exe`.

- The alias is now named after the program the launcher starts for that Application. The
  name comes from the PSF `config.json`: the one next to the launcher first, then the one
  at the package root, then any other with an `applications` list.
- It falls back to the Id only when no config maps the app. The once-per-package rule still
  applies.
- To make this possible, `_MsixMutateManifest` passes the unpacked package folder to the
  mutate block as a second argument, and `Invoke-MsixManifestTransform` gained
  `-ArgumentList`.

### Fixed: PSF was injected into Chromium-based apps that did not need it

`PluginDirectory` flagged a captured Chrome's `Application\<version>\Extensions` and
`Locales` folders and added `PsfLauncher64` plus `FileRedirectionFixup`. Chrome never writes
to those folders, so the finding is a false positive there. Launch-tested in Windows
Sandbox:

| | Window appears | CPU | chrome.exe exit codes |
|---|---|---|---|
| With PSF | after 50.5 s | 74 s | one exits 0x1 |
| Without PSF (`Remove-MsixPsf`) | after 9.3 s | 26 s | all 0x0 |

Chromium's sandboxed child processes (renderer, GPU, utility) refuse injected third-party
DLLs. An Electron app (Azure Storage Explorer) under PSF also exited at once with 0x3, though
that is not verified without PSF.

- **Chromium-based targets are detected from marker files**, in the executable's folder or a
  version subfolder (`Application\<version>\` for Chrome and Edge, `app-<version>\` for
  Squirrel-installed Electron apps):
  - on their own: `chrome_elf.dll`, `msedge_elf.dll`, `libcef.dll`, `resources\app.asar`;
  - or a V8 snapshot (`v8_context_snapshot.bin` / `snapshot_blob.bin`) next to Chromium's
    `icudtl.dat`.

  Checked against real packages: Chrome, Mattermost and Figma (Electron), bare Electron,
  Opera GX. Telegram (Qt), Java, Python and K-Lite are not flagged.
- **The rule applies to the Application PSF wraps** (`Add-MsixPsfV2` wraps the first one),
  and only to a package without PSF yet. A package that already has a PsfLauncher entry
  point or the PSF runtime is left as it was.
- **What changes for such a target**, each with a warning that says why:
  - `PluginDirectory` keeps only its manifest change (write virtualization) and adds no PSF;
    with `-LegacyPluginFix`, which is PSF only, it is skipped;
  - `InjectPsf` is skipped;
  - `DeduplicateBundledRuntime` declares the framework without the `JAVA_HOME` /
    `DOTNET_ROOT` PSF wiring;
  - in `Invoke-MsixAutoFix`, the `Recommended:InjectPsf` stage and the PSF-based splash
    screen are skipped.
- **Unchanged:** `Add-MsixPsfV2` called directly, playbooks and remediation plans. These
  are explicit choices.

### Tests

- `MSIX.AutoFixBatching.Tests.ps1`:
  - each stage makes one call: for 100 handlers, for its services and for two
    certificates;
  - an entry that would be rejected is skipped;
  - a service whose executable was removed is skipped;
  - `-Handlers` and `-Services` produce byte-identical manifests to one call per item, in
    one mutation instead of N;
  - a type is never declared twice;
  - with real MakeAppx, the batched package packs with the same manifest.
- `MSIX.RemovalManifestRefs.Tests.ps1`:
  - the helper is run on a manifest with every kind of reference;
  - with real MakeAppx: a Chrome-like package without its updater still packs,
    `setup.exe` survives as an Application entry point, `Remove-MsixPsf` re-points an
    alias, and `DeduplicateBundledRuntime` strips a JRE together with its alias and
    loader path.
- `MSIX.AliasSharedExecutable.Tests.ps1`:
  - the candidate selection, and `Add-MsixAlias` with `-All` and with explicit AppIds;
  - a PSF-launched app named after its `config.json` target, the Id fallback, and the
    once-per-package rule across PSF and plain apps;
  - with real MakeAppx, the `AddAliases` stage on a Java/Python-shaped package, and a PSF
    app's `pythonw.exe` alias.
- `MSIX.VfsPathMapping.Tests.ps1`:
  - every canonical token and older spelling;
  - the old folder names are never produced;
  - absolute host paths;
  - the shell-handler, context-menu and service scanners return only files in the package;
  - the stages warn about and skip unresolved or removed files;
  - `Add-MsixLegacyContextMenu`'s token mapping;
  - with real MakeAppx, a K-Lite-shaped package whose declared handler DLLs are all in the
    package.
- `MSIX.SnippetInjection.Tests.ps1`: the folder-token test now creates the file it maps,
  and a new test pins `$null` for a file that is not in the package.
- `MSIX.ChromiumNoPsf.Tests.ps1`:
  - detection on the Chrome, Edge, Electron (with and without `app.asar`), Squirrel, CEF,
    Opera and root layouts, and no detection for Qt, a lone V8 snapshot, CEF in a helper
    subfolder, or a sibling folder;
  - only the first Application counts, and packages that already carry PSF are left
    alone;
  - the planner's decisions: the stages that still run and the ones that are skipped,
    plain apps unchanged, the runtime wiring, and `Invoke-MsixAutoFix`;
  - with real MakeAppx, a Chrome-shaped package whose post-process output has no PSF.

## v0.75.3 - 2026-11-15 — Keep a verified SDK toolchain when the newest release is rejected

### Fixed: `Initialize-MsixToolchain` failed on machines that already had a working toolchain

`Update-MsixSdkTool`, which `Initialize-MsixToolchain` runs first, always moves to the
newest stable `Microsoft.Windows.SDK.BuildTools`. When that release was rejected by
Authenticode verification (as 10.0.28000.2957 was until 0.75.1 trusted
`CN=Microsoft Windows Kits Publisher,`), `Install-MsixSdkTool` left the installed `Tools\`
alone, because it verifies before it copies. Its error still reached the caller, though.
Toolchain setup therefore failed on machines whose installed tools worked fine, and the
next time Microsoft moves a file to a new signer it would happen again.

Now, when the update is rejected and SDK tools are already installed:

- **The installed tools are re-verified** with the check `Get-MsixToolsRoot` and
  `Set-MsixToolsRoot` apply before the module runs them. They are kept only if they
  pass. The session's cached tools root does not change.
- **One warning** is written with `Write-Warning`, so `-WarningVariable` and CI logs
  capture it and `Set-MsixLogLevel -Level Error` cannot hide it. It names the rejected
  version and the kept one. After that comes the full error `Install-MsixSdkTool` would
  have thrown: the rejected files and their signer, what to pin, and the `signers.json`
  governance route.
- **The result** has `Updated = $false`, plus the `Version` and `Architecture` of the
  kept install and a new `RejectedVersion` property. `Initialize-MsixToolchain` carries
  on with its other components.
- **`Get-MsixToolsRoot` does not quote the rejection** as the likely cause of a missing
  `MakeAppx.exe`, because nothing is missing.

These are unchanged and still an error:

- a machine with no SDK tools yet, which gets the 0.75.1 error;
- installed tools that no longer pass verification. The rejection is thrown, and the
  reason the tools could not be kept is logged;
- any failure other than a rejection, such as NuGet being unreachable or a failed
  download.

### SDK rejection advice

- When the installed tools are already at least the version this module release was
  verified against, the advice no longer offers `Install-MsixSdkTool -Version` for that
  version. That would be a no-op or a downgrade, so it says there is nothing to pin.
- It no longer says that `Initialize-MsixToolchain` and `Update-MsixSdkTool` always move
  to the newest version. They try it on every run and, while it is rejected, keep the
  verified install and warn. `Initialize-MsixToolchain -Skip Sdk` skips that check.
- Both are opt-in switches on the shared `_MsixFormatToolRejection`, so the PSF advice
  is unchanged. `Update-MsixPsfBinary` still fails when the latest PSF release is
  rejected.

### Tests

- `MSIX.SdkToolInstall.Tests.ps1` now also runs `Update-MsixSdkTool` with the NuGet calls
  and Authenticode mocked. It covers:
  - keeping and warning on an existing install;
  - still failing on a fresh machine;
  - not keeping an installed `signtool.exe` whose signature no longer verifies;
  - still failing on a download error;
  - no pin suggestion for an install at or above the verified version.
- It runs `Initialize-MsixToolchain`'s SDK step against a test folder, with the other
  components skipped: it carries on over an existing install and still fails on a fresh
  machine.
- `Update-MsixSdkTool` and `Initialize-MsixToolchain` come off the coverage map's
  excluded lists.

## v0.75.2 - 2026-11-15 — Process Monitor, DebugView and msixmgr installs copy their files again

### Fixed: `Install-MsixProcMon`, `Install-MsixDebugView` and `Install-MsixMgr` installed nothing

The three installers share `_MsixInstallArchiveTool`. It downloads the zip, extracts it to a
stage folder, Authenticode-verifies the stage, copies it into the destination and writes an
`.installed` marker. Since v0.71.0 (the named-parameter sweep) the copy was:

```powershell
Copy-Item -LiteralPath (Join-Path -Path $stage -ChildPath '*') -Destination $Destination -Recurse -Force
```

`-LiteralPath` never expands wildcards, so this looked for an item literally named `*` and
copied nothing:

- **Windows PowerShell 5.1** raised no error at all.
- **PowerShell 7** raised `Cannot find path '...\extracted\*' because it does not exist.` as a
  non-terminating error. That rolled the install back only when the caller's
  `ErrorActionPreference` was `Stop`.

Otherwise the install carried on, wrote its marker and returned `Updated = $true`. The tool
looked installed while its folder held only the marker, and every later `Install-*` call
reported it as already installed. `Initialize-MsixToolchain` installs all three by default, so
a default toolchain had no Process Monitor, DebugView or msixmgr. Commands that use them, such
as `Start-MsixDebugSession` and `New-MsixAppAttachImage`, reported them as not found.

The copy now lists the stage with `Get-ChildItem -LiteralPath` and copies each item with
`Copy-Item -LiteralPath`, so the `-LiteralPath` rule still holds, and a destination with `[` or
`]` in its path works. The copy also runs with `-ErrorAction Stop`, so a failed copy rolls the
install back instead of being followed by a marker.

### Folders the bug left behind are repaired automatically

A tool folder that holds its install marker and nothing else now counts as not installed:

- `Install-MsixProcMon`, `Install-MsixDebugView` and `Install-MsixMgr` reinstall it, with a
  warning, instead of reporting it as already installed.
- `Update-MsixProcMon`, `Update-MsixDebugView` and `Update-MsixMgr`, and so
  `Initialize-MsixToolchain`, reinstall it instead of reporting it fresh. Before, a recent
  marker kept the empty folder for up to 30 days (60 for msixmgr).

No `-Force` is needed. A real install leaves the archive's files beside the marker, so this
never reinstalls one.

### Tests

- The new `MSIX.ArchiveToolInstall.Tests.ps1` runs the three installers end to end on a real
  zip, with only the download and `Get-AuthenticodeSignature` mocked. It covers:
  - the DebugView and Process Monitor layouts, and msixmgr's per-architecture folders;
  - `-Force` over an existing install;
  - a destination path with `[` and `]` in it;
  - an unsigned binary, which leaves no destination and no marker;
  - a copy error, which no longer leaves a marker;
  - the marker-only repair, through `Install-MsixDebugView` and `Update-MsixDebugView`.

  Against the previous code every case except the unsigned binary fails, under both Windows
  PowerShell 5.1 and PowerShell 7.
- `Install-MsixDebugView`, `Install-MsixMgr` and `Install-MsixProcMon` come off the coverage
  map's environment-bound list, and `Update-MsixDebugView` comes off its permanent exclusions.

CI provisions the toolchain with `-Skip Procmon,DebugView,MsixMgr,Runtime`, and no test ran
these installers, which is how the regression went unnoticed.

### Docs

- `TEST-PLAN.md` Scenario 12 ran `Initialize-MsixToolchain -ToolsRoot`, a parameter that does
  not exist. It now runs `Initialize-MsixToolchain` and says where the tools land. It also
  notes that msixmgr is not Authenticode-verified by default, and checks that the tool folders
  hold the tools rather than only their markers.

## v0.75.1 - 2026-11-15 — The Windows Kits Publisher SDK signer, and saying why an SDK install failed

### Fixed: unpinned `Install-MsixSdkTool` / `Initialize-MsixToolchain` failed on every fresh machine

`Microsoft.Windows.SDK.BuildTools` **10.0.26100.9457** and **10.0.28000.2957**, both
published 2026-10-28, sign `appxsip.dll` (x64 and x86) with a certificate whose subject
is `CN=Microsoft Windows Kits Publisher, O=Microsoft Corporation, L=Redmond,
S=Washington, C=US`. That CN was not in `signers.json`, so the SDK install verified 42
of the 43 x64 binaries, rejected `appxsip.dll` and rolled back. The caller then got
`Get-MsixToolsRoot`'s "MakeAppx.exe not found". Machines that already had an older
toolchain kept it, but `Initialize-MsixToolchain` failed on them too, because
`Update-MsixSdkTool` tried to move to the new release. The last good release was
10.0.28000.2705, which is the one CI provisioned for 0.75.0.

`signers.json` now lists **`CN=Microsoft Windows Kits Publisher,`**, prefix-only like
the other Microsoft entries. This was verified before adding it:

- **Chain:** leaf → **Microsoft Windows Code Signing PCA 2024** (`D30F05F6…2A94`) →
  **Microsoft Root Certificate Authority 2010** (`3B1EFD3A…5BD5`). That is the same
  intermediate and root as the `CN=Microsoft Corporation` certs on `signtool.exe` and
  `makeappx.exe` in the same package.
- **EKU:** *Windows Kits Component* (`1.3.6.1.4.1.311.10.3.20`) plus Code Signing.
- **Signatures:** every one is `Valid`. The nupkg itself is author-signed by Microsoft
  and countersigned by NuGet.org.
- **Why prefix-only:** two leaf certs are already in use (`2C3BD48A…6B49` on x64/x86
  `appxsip.dll`, `DC42495E…E94C` on arm64). Both are valid 2026-03-05 → 2027-03-03, so
  a thumbprint pin would break at the next yearly rotation.
- **Scope:** in arm64, 31 of the 43 binaries already use this signer, including
  `signtool.exe` and `makeappx.exe`, so expect more x64 files to follow.

A real unpinned `Install-MsixSdkTool` now installs 10.0.28000.2957 for x64 (43
binaries) and for x86 (42).

### Clearer failure when a BuildTools release is rejected

- **Every rejected file is reported, grouped by signer.** `_MsixVerifyAuthenticodeFolder`
  used to stop at the first rejected binary. When a release moved several files to a
  new signer, you needed one failed install per file to find them all, and the first
  error couldn't say whether one `signers.json` entry would cover every file. It now
  verifies every file and throws once. It is still fail-closed: one rejected file fails
  the whole folder. Invalid or missing signatures are listed separately and are not
  presented as something `signers.json` can fix.
- **`Install-MsixSdkTool` says what happened and what to do.** The error now covers:
  - that nothing was copied, and that an existing install was left as it was;
  - which files were rejected, and their signer;
  - the newest version this release was verified against, to pass to `-Version`
    (`10.0.28000.2957`), with the `Initialize-MsixToolchain -Skip Sdk` follow-up;
  - the `signers.json` governance route, with a link.

  When the rejected version *is* the verified one, the error says so instead, because
  then a new upstream signer is not the explanation.
- **`Get-MsixToolsRoot` quotes the cause.** If an `Install-MsixSdkTool` failed earlier
  in the session, the "MakeAppx.exe not found" error now starts with that failure. It
  no longer sends you straight back to the install that just failed.

### TMurgent PSF: pin a release with `-Version`; CI uses the last signed one

TMurgent PSF **v2026.10.13** and **v2026.11.14** ship `PsfLauncher*`, `PsfRuntime*` and
every fixup **unsigned**: 25 of 33 binaries are `NotSigned`, and only the Microsoft
redistributables in the zip are signed. The module rightly refuses them, because
`signers.json` cannot vouch for an unsigned binary. So `Install-MsixPsfBinary` and
`Initialize-MsixToolchain` have failed on fresh machines since 2026-10-14, and CI with
them. **v2026.07.01** is the last release signed by `CN=TMurgent Technologies LLP`
(`890C5C4E…3296`).

- **Pin a release:** `Install-MsixPsfBinary` and `Update-MsixPsfBinary` take
  **`-Version <tag>`** to install or keep a specific release. It is verified exactly
  like the latest. When that release is already installed, `Update-MsixPsfBinary
  -Version` does nothing and makes no GitHub query.
- **Actionable rejection:** a rejected PSF release gets the same error layout as the
  SDK. It covers:
  - that nothing was copied, and that an existing install was kept;
  - which files were rejected;
  - `Install-MsixPsfBinary -Version v2026.07.01` (`$script:PsfKnownGoodVersion`), with
    `Initialize-MsixToolchain -Skip Psf` as the follow-up;
  - for unsigned files, that `signers.json` cannot fix them.
- **CI provisions PSF at `$script:PsfKnownGoodVersion`** instead of the latest
  release, so the version a rejection tells you to pin is re-verified on every build.
  For users, the default is still the latest release.
- **CI authenticates its GitHub API lookups.** The provisioning steps map the job
  token into `GITHUB_TOKEN`, which the module already sends only to
  `api.github.com`. Anonymous calls from shared runner IPs failed with
  `403 (rate limit exceeded)`. The workflow now also declares
  `permissions: contents: read`.

### Tests

- The new `MSIX.SdkToolInstall.Tests.ps1` runs `Install-MsixSdkTool` end to end with
  the NuGet calls and Authenticode mocked. It covers:
  - picking the newest stable version;
  - the Kits Publisher layout;
  - a rejection, with rollback;
  - an existing install kept in place;
  - not suggesting the rejected version itself as the pin.

  It also covers the folder verifier and the `Get-MsixToolsRoot` message.
  `Install-MsixSdkTool` therefore comes off the coverage map's environment-bound list.
- `MSIX.TrustedPublishers.Tests.ps1` checks the new entry, and checks that a longer
  CN that only starts with it is still rejected.
- `MSIX.PsfBinaries.Tests.ps1` covers:
  - the PSF `-Version` pin;
  - the unsigned-release rejection, with rollback;
  - a pinned install surviving a rejected update to the latest release;
  - `Update-MsixPsfBinary -Version` doing nothing when the release is already
    installed, and installing it otherwise;
  - the URL escaping of the tag.

  `Update-MsixPsfBinary` therefore comes off the coverage map's permanent exclusions.

## v0.75.0 - 2026-08-04 — Bulk / fleet analysis

The module's unit of work was one package. A packaging team's unit of work is a
**catalogue** — "we have 200 apps to migrate, which break and which can you
fix?" — and the project's own 1.0 gate needs the same thing at corpus scale.

### `Invoke-MsixBulkAnalysis`

Runs investigate → plan over a folder of packages and emits one comparable row
each: `Clean` / `AutoFixable` / `NeedsManual` / `Incomplete` / `Error`, with the
finding count, categories and planned fixes.

A `foreach` around `Invoke-MsixInvestigation` does not survive real use, so this
is built around four properties:

- **Isolation** — every package runs in its own `try`/`catch`. A corrupt or
  hostile package produces an `Error` row; it never ends the run. Verified with
  a deliberately corrupt package in the set.
- **Streaming** — each row is appended to `-ReportPath` as soon as it is known,
  so a run killed at package 180 keeps the first 179 results.
- **Resumable** — `-Resume` reads the existing report and skips what is already
  recorded, so a multi-day corpus run can be stopped and restarted at will.
- **No duplicated logic** — the `AutoFixable` verdict is decided by asking the
  real planner (`Invoke-MsixAutoFixFromAnalysis -DryRun`) what it *would* do,
  rather than keeping a second copy of the fixable-category list here. A second
  copy would drift from the first, which is the defect class that produced the
  three manifest bugs fixed in 0.74.0.

It also refuses to flatter the result: a package whose scan hit a `ScannerError`
or an unavailable offline-registry API is reported **`Incomplete`**, never
`Clean` — an incomplete scan must not be presentable as a clean one (#140).

Deliberately **serial** for now. The module keeps session state in script scope
(resolved tools root, memoized offreg probe, log file handle), so concurrent
analyses inside one process would race on it. Throughput comes from `-Resume`
plus long runs until that state is made concurrency-safe; correctness first.

### Storefront

README rewritten problem-first with PSGallery/CI/test badges, and the repository
given a real description and topics. The previous README opened with a feature
list and a stale version header.

## v0.74.1 - 2026-08-04 — Completing the audit: #147, #152, #153

0.74.0 closed these three issues only partially. This finishes them.

### CI

- **Both lanes now provision the toolchain** with `Initialize-MsixToolchain`, so
  the 10 PSF-dependent tests that used to skip actually run — including the
  regression guards for the `OrderedDictionary.ContainsKey` crash (#138) and the
  `Remove-MsixPsf` data-loss fix (#145). A skipped guard protects nothing.
  ProcMon / DebugView / msixmgr / the App Runtime are deliberately skipped: no
  test needs them, they add four more download endpoints to every build (the
  ProcMon extract fails intermittently even locally), and msixmgr carries a
  documented Authenticode exception (upstream signing is broken,
  microsoft/msix-packaging#710) that has no business running on every push.
- `actions/upload-artifact` bumped to **v7**, which runs on Node 24. Both v4 and
  v5 declare `using: node20`, so the runner force-migrated them and warned on
  every build; v6 was the first Node 24 line. Verified against each tag's
  `action.yml` rather than assuming a newer major implies a newer runtime.
  `actions/checkout@v6` was already Node 24.

### Security (#147, completed)

- **The verification bypass no longer requires — or grants — anything persistent.**
  `MSIX_SKIP_TOOL_VERIFICATION` as a process/user environment variable is now
  **ignored**: a non-admin could persist it in `HKCU\Environment`, after which
  every *future* session in that user's context silently trusted an arbitrary
  tools root. The supported escape hatch for air-gapped agents is the new
  **`Set-MsixToolVerification -Enabled $false`** — session-scoped, in-memory, and
  **no administrator rights required**. (The module must never require elevation;
  that is the whole reason it parses hives through `offreg.dll` rather than
  `reg.exe load`, which demands `SeBackupPrivilege`/`SeRestorePrivilege`.) A
  machine-scoped value is still honoured for fleet configuration — note that
  *reading* it needs no admin, only writing does.
- **Helper executables are verified before they are executed.**
  `Resolve-MsixProcMonPath` and `Resolve-MsixDebugViewPath` now Authenticode-check
  every candidate. ProcMon loads a kernel driver, so it runs **elevated**, and the
  old resolver trusted both a user-settable `MSIX_PROCMON_PATH` and a fixed
  `C:\PSF\ProcessMonitor\Procmon.exe` fallback — a directory any standard user can
  create, because the root of `C:` grants Authenticated Users
  `CreateDirectories`. That was a local privilege-escalation path. Untrusted
  candidates are skipped rather than fatal, so a poisoned override cannot deny
  service either.

### Correctness (#153, completed)

- **`_MsixOfflineSaveHive`'s return value is no longer discarded.** It signals
  failure only by returning `$false`, so a failed save shipped a **signed**
  modification package containing none of the requested registry keys, exit code
  0, and a log line claiming success. (It also leaked a `[bool]` into the output
  stream.)
- **Idempotency guards** added to `Add-MsixFileTypeAssociation`,
  `Add-MsixShellVerbExtension`, `Add-MsixFileExplorerContextMenu` and the `Rule`
  element of `Add-MsixFirewallRule`. All four appended unconditionally, so a
  re-run — or `Invoke-MsixPlaybook` replaying a step list verbatim — produced
  duplicates, and a conflicting FTA makes `Add-AppxPackage` reject the package.
- **The rest of the `@($null)` cluster** — 15 further sites across 15 files.
- **`Invoke-MsixAutoFixLoop -CaptureTrace` now works.** It called
  `Invoke-MsixProcMonCapture -PackagePath`, which is not a parameter of that
  cmdlet, inside a `catch` that logged and continued — so the documented feature
  had never once produced a `.pml`, and the `NoRegressions` stop condition never
  received delta data.
- **`Test-MsixSignature`** includes `NotTrusted` in `NeedsSelfSign`; such a
  package will not install in a clean sandbox, which is exactly what `-AutoSign`
  is for.
- **`Add-MsixVcRuntimeBundle`** no longer coerces an undetectable (or arm64)
  architecture to x86 while logging "auto-detected", and no longer packs a
  **partial** bundle as success — both shipped a package that fails at launch.
- **`Write-MsixLog`** writes UTF-8 with `-LiteralPath`. The ANSI default on 5.1
  turned the arrows and box drawing this module emits into literal `?`, and
  `-Path` treated `[` `]` in a log path as wildcards and silently dropped the line.

### Test coverage (#152, completed)

- **Never-invoked exported functions: 73 → 26**, and all 26 that remain are
  genuinely environment-bound (network installers, Hyper-V/VHDX, the ProcMon
  kernel driver, Windows Sandbox, or a live installed package). Each is listed
  with its reason.
- **The ratchet now guards the whole exported surface**, not just
  `Add`/`Remove`/`Set`/`Update` mutators — the narrow scope is how 73 functions
  came to be uncovered with nothing reporting it. Three orchestrators
  (`Invoke-MsixAccelerator`, `Invoke-MsixAutoFixLoop`,
  `Invoke-MsixRemediationPlan`) are recorded as real debt with a ceiling so the
  list can only shrink.
- **Authenticode rejection is finally tested.** Both existing tests mocked
  `Get-AuthenticodeSignature` to return `Valid`, so the `throw` branch — the
  control that stops a planted toolchain binary from being executed — had never
  executed. Every rejection reason is now driven, plus a valid-signature-but-
  untrusted-publisher case and a positive control.
- **Read-only scanner matrix**: all 15 scanners are exercised against a
  well-formed package, against the degenerate manifest shape the module itself
  generates (no `<Applications>`/`<Extensions>`/`<Capabilities>` — the shape that
  produced the null-deref class), and against a missing package to prove they
  fail loudly instead of returning an empty, clean-looking result.
- **Code coverage is measured in CI** and reported in the job summary; there was
  no measurement at all before.
- Test isolation: the update-check tests wrote to the **real** user cache at
  `%LOCALAPPDATA%\MSIX\update-check.json`, poisoning it with a mocked version and
  producing a false "1.0.0 is available" notice.

## v0.74.0 - 2026-08-03 — Hardening: data loss, signing security, PS 5.1

Outcome of a full-codebase audit (security, enterprise stability, PS 5.1
compatibility, test/CI quality). Everything below shipped in 0.73.x; several
items could destroy or corrupt an operator's package, or hand a local attacker
control of what the organisation signs. Filed as issues #145–#153.

### Data loss (#145)

- **`Remove-MsixPsf` destroyed payload in PSF-free packages.** The delete loop
  ran unconditionally with patterns as generic as `config.json` and
  `*Fixup*.dll`, recursed over the whole package, and because deletions alone
  counted as "changed" the result was repacked, signed, and moved over the
  operator's original — exit code 0. An Electron/.NET app shipping its own
  `resources\app\config.json` simply lost it. Now gated on real PSF presence
  (manifest `PsfLauncher` reference or PSF binaries), and the patterns are
  precise: known/config-declared fixup DLLs, and only the parsed PSF
  `config.json` — never an application's own file of that name.
- **`Add-MsixVcRuntimeBundle` packed and signed over the input file.** The only
  mutator that skipped the scratch pattern, and it had no `-UnsignedOutputPath`.
  A signing failure (expired cert, unreachable timestamp server) left an
  unsigned repack where a signed package had been, unrecoverably. Now builds to
  scratch, signs, then moves atomically; `-UnsignedOutputPath` added.
- **`-WhatIf` was broken across all ~46 mutators.** `New-MsixWorkspace` used
  `New-Item`, which honours the `$WhatIfPreference` inherited through the module
  scope chain, so the directory was never created, `Get-Item` failed, and the
  function returned an empty string. Created with `-WhatIf:$false` now (the
  workspace is private scratch, not a user-visible side effect).
- **`-UnsignedOutputPath` could destroy the artifact it promised to keep.** All
  four repack sites copied with `-ErrorAction SilentlyContinue`, logged
  "preserved" unconditionally, and then deleted the scratch in `finally`. A
  failed copy left the operator following a log line to an empty path. The new
  `_MsixPreserveUnsigned` creates the destination directory, copies with
  `-ErrorAction Stop`, and logs at **Error** when preservation actually failed.

### Security (#147, #148)

- **Signing-toolchain hijack.** `_MsixSetVerifiedToolsRoot` verified exactly
  three `.exe` files, but SDK `signtool.exe` is side-by-side-manifest-bound to
  load `wintrust.dll` / `mssign32.dll` / `AppxSip.dll` from its **own**
  directory. An attacker able to write that directory could keep the genuine
  Microsoft-signed executables (passing the check) and plant a trojaned
  dependency DLL beside them, executing code inside the process holding the
  organisation's code-signing key. Every `.exe`/`.dll` in the resolved root is
  now verified, and a root with no verifiable payload is refused.
- **Tool discovery reached a user-writable directory.** The parent-walk went up
  four levels and selected the lexically highest sibling containing
  `Tools\MakeAppx.exe`; for a `-Scope CurrentUser` install that reaches
  `~\Documents`, so `~\Documents\zzz\Tools\` won on every session. Now one level.
- **Fail-open verification branch.** If `_MsixVerifyAuthenticode` was not in
  scope the root was cached and trusted with no warning at all. Now throws.
- **The bypass notice was silenceable.** `MSIX_SKIP_TOOL_VERIFICATION` announced
  itself only through `Write-MsixLog` (i.e. `Write-Information`), invisible to
  `-WarningVariable` and dropped under `Set-MsixLogLevel -Level Error`. It now
  also goes to the real Warning stream.
- **The PFX password was written to the log file.** `Invoke-MsixProcess` logged
  the full argument vector at Debug, and `Write-MsixLog` appends to the file set
  by `Set-MsixLogFile` — so the module's own documented troubleshooting flow
  wrote the code-signing password to disk in clear text, where CI artifact
  upload and log shippers collect it. The value following a secret-bearing
  switch (`/p`, `-p`, `--password`) is now redacted.
- **`SignerSignEx` left the PFX private key on disk.** `PersistKeySet` is
  required (a separate `signtool.exe` process must reach the key), but removing
  the certificate context does not remove the key container — so every run
  deposited a copy of the organisation's signing key in the user's roaming
  profile, extractable because the key is also `Exportable`. The container is now
  deleted explicitly (CNG and legacy CAPI paths); verified that the key-file
  count returns to baseline.

### Windows PowerShell 5.1 (#146)

The module declares `PowerShellVersion = '5.1'`, but every CI job ran under
`pwsh` 7, so this whole class was invisible. PSScriptAnalyzer's compatibility
rules do not flag PS7-only *cmdlets* or *parameters*.

- **`Join-String` (PS6+)** in the ComServer scanner threw inside a `try` whose
  `catch` converted it into a generic scanner error — so on 5.1 the real finding
  was silently replaced and the operator saw a scan that "succeeded".
- **`Get-PfxCertificate -Password` (PS6+)** made `Set-MsixScriptSignature` and
  `Add-MsixStandardScript -Pfx` unusable on 5.1. Now constructs
  `X509Certificate2` from the file + `SecureString` directly.
- **`-Encoding utf8` means BOM on 5.1 and no BOM on 7.** That put a BOM in the
  Trusted Signing metadata JSON, which `System.Text.Json` rejects outright — on
  the module's **default** signing backend — and in PSF `config.json`, where the
  module's own validator could not see it because `Get-Content -Raw` strips the
  BOM on 5.1. New `_MsixWriteUtf8` makes the choice explicit and identical on
  both editions: no BOM for machine-parsed JSON/XML/HTML, BOM for generated
  `.ps1`. Templates are now read as UTF-8 explicitly too.
- The 5.1 CI lane now resolves every command and parameter in the module against
  real 5.1 metadata.

### Manifest correctness (#153)

Found by writing the first behavioural tests for functions the coverage ratchet
had falsely certified. All three produced manifests MakeAppx refuses to pack, so
the affected cmdlets could never produce a usable package:

- `Add-MsixLoaderSearchPathOverride` emitted attribute `LoaderSearchPath`;
  `CT_LoaderSearchPathOverride` in `UapManifestSchema_v6.xsd` requires
  `FolderPath`.
- `Add-MsixLoaderSearchPathOverride` declared the extension under **Application**
  extensions; MakeAppx requires `windows.loaderSearchPathOverride` under
  `<Package>`.
- `Add-MsixFirewallRule` passed the caller's casing through to a schema that
  requires lowercase, so `-Direction In` produced "The attribute 'Direction' with
  value 'In' failed to parse".

### Reliability and CI (#150, #151, #152)

- **Workspace leak.** `_MsixMutateManifest` created the workspace *before* the
  `try` whose `finally` removes it, so any pre-pack failure — most commonly the
  caller's own mutate block rejecting an unknown `-AppId` — abandoned a fully
  unpacked package in `%TEMP%`. This helper backs ~46 mutators: **1,077 stale
  `msix-*` directories** were found on one ordinary dev machine, the oldest ~3
  months old. `_MsixUnpackForCompare` and `_MsixResolveScanWorkspace` leaked
  permanently on a failed unpack, since the path was never returned to a caller.
- **CI never provisioned PSF**, so every PSF-dependent test skipped — including
  the `Add-MsixPsfV2` re-injection guard for the `OrderedDictionary.ContainsKey`
  crash (#138) and the `Remove-MsixPsf` round-trip. Those guards had never once
  executed on a CI runner. Provisioning failure is now fatal instead of a
  `::warning::` that produced a green build with ~96 tests silently skipped, and
  the lane asserts a passed-count floor so an all-skip run is red.
- **The coverage ratchet was measuring the wrong thing.** It defined "invoked" as
  a regex over test source text, so `Get-Command Add-MsixFoo -Module MSIX`
  counted as coverage — and so did `Context`/`It` **titles**. The debt list read
  EMPTY while 12 mutators were never called. Replaced with AST `CommandAst`
  detection; six mutators gained real behavioural tests (which immediately
  exposed the three manifest bugs above).
- `Test-MsixFixtureToolingAvailable` accepted only `<root>\Tools\MakeAppx.exe`,
  so it returned `$false` on hosts using the system Windows SDK (where
  `makeappx.exe` sits at the root), silently disabling integration coverage.

### New

- **PSGallery update notification on import.** Tells an interactive operator when
  a newer version is published, so field fixes actually reach the people running
  the module. Silent in CI and non-interactive hosts, cached for 24h, hard
  network timeout, and every failure swallowed — an update notice must never
  slow or break `Import-Module`. Opt out with
  `$env:MSIX_NO_UPDATE_CHECK = '1'`.

## v0.73.4 - 2026-07-08 — Diagnostic: surface heuristic scanner failures (#140)

Generalizes the 0.73.3 offreg honesty fix to the whole scanner pipeline.
`Get-MsixHeuristicFinding` runs each read-only scanner in its own try/catch so
one broken scanner can't abort the analysis — but the catch swallowed the
failure at **Debug** level, so a scanner that failed for an environmental reason
(missing DLL, absent tool, denied path in a headless image) silently dropped an
entire finding category, and the report looked identical to a clean package.

- **`_MsixAddScannerError`** — new helper: on a scanner throw it logs at Warning
  and appends a low-severity `ScannerError` finding naming the scanner + the
  underlying error, so an incomplete analysis is visible. `[AllowEmptyCollection()]`
  so it works even when the first scanner fails before any finding is added.
- **`_MsixAddOffregScannerError`** — the registry-derived scanners (ShellExt/
  ShellVerb, services, preview/property/thumbnail handlers, uninstall keys, run
  keys, COM servers) defer to the single `OfflineRegistryUnavailable` umbrella
  finding when `offreg.dll` is absent, rather than emitting one redundant
  `ScannerError` each; a genuine failure while offreg IS present still surfaces.
- Every `catch { Write-MsixLog -Level Debug … }` in `Get-MsixHeuristicFinding`
  now routes through these helpers.
- The **Run-key** scanner (offreg-dependent) was previously *unwrapped*, so on a
  host without `offreg.dll` it threw `DllNotFoundException` that aborted the
  whole analysis; it is now wrapped and gated. The Uninstaller and Alias loops
  were likewise wrapped for consistency.
- Minor: the availability-probe `catch` in `_MsixTestOffregAvailable` now
  Debug-logs, for symmetry.

Regression coverage in `MSIX.ScannerError.Tests.ps1`.

Also in this release, two fixes to the offreg / scanner work above (both found
by running `Invoke-MsixInvestigation` on a real package on a Win11 host):

- **offreg probe robustness.** `_MsixTestOffregAvailable` probed via the newer
  `LoadLibraryW` method added to `MsixOffReg` in 0.73.3. A .NET type cannot be
  redefined once loaded, so a session that had imported an *older* module
  version (whose `MsixOffReg` predates `LoadLibraryW`) kept the old type; the
  probe then threw "method not found", was caught, and reported offreg.dll
  **missing on a Win11 host that has it** — silently dropping every
  registry-derived finding (shell extensions, services, …). The probe now
  exercises `ORCreateHive` (present in every version of the wrapper), so it
  tests the exact P/Invoke binding the scanners use and survives a stale cached
  type. `DllNotFoundException` => unavailable; any other error => the DLL bound,
  so available.
- **Manifest-fix NRE.** The manifest-level block in `Get-MsixHeuristicFinding`
  called `.SelectSingleNode` on `$mf.Package.Properties` (null when a package
  has no `<Properties>`) and iterated `@($mf.Package.Extensions.Extension)`
  which is `@($null)` — an array holding one `$null` — when there is no
  package-level `<Extensions>`. Both NRE'd and aborted the block, dropping every
  manifest-fix finding for those very common shapes. `<Properties>` access is
  now guarded and the extension lists are null-stripped.
- **Windows PowerShell 5.1 compatibility (#142).** The module declares
  `PowerShellVersion = '5.1'` but decorated ~20 parameters across five files
  with the `ErrorMessage` named argument on `[ValidatePattern]` — a property
  added in PowerShell 6.0. Under Windows PowerShell 5.1 that threw
  `Property 'ErrorMessage' cannot be found for type ValidatePatternAttribute`
  at parameter binding, so affected functions (e.g. `Add-MsixLegacyContextMenu`,
  hit via an `AddLegacyContextMenu` autofix on a Server Core worker) were
  unusable on 5.1 despite the advertised floor. Every `ErrorMessage =` argument
  was removed; the `ValidatePattern` regex still enforces the rule (only the
  custom message text is lost). **Why CI missed it:** every job ran under
  `pwsh` 7, where the argument is valid — the 5.1-only binding failure was never
  exercised. A new **Windows PowerShell 5.1 CI lane** (`compat-ps51`) now imports
  the module under `powershell` and forces every exported function's parameter
  attributes to instantiate via `Get-Command -Syntax`, plus a fast static guard
  in `MSIX.Ps51Compat.Tests.ps1`.

## v0.73.3 - 2026-07-08 — Windows container / Server Core: honest offreg.dll handling

`offreg.dll` (the Offline Registry API) parses a package's `Registry.dat` from
disk without mounting it, and every registry-derived scanner P/Invokes it:
ShellExt / ShellVerb handlers, Windows services, preview / property / thumbnail
handlers, uninstall keys, run keys, and COM servers. It ships in `System32` on
client Windows 10/11 but is **absent from Windows Server Core containers**,
where those calls threw `DllNotFoundException` that the heuristic aggregator
swallowed at Debug level — silently dropping shell extensions (and their
`AddLegacyContextMenu` autofix) with no indication the report was incomplete.

- **`_MsixTestOffregAvailable`** — new memoized probe that `LoadLibraryW`s
  `offreg.dll` and returns whether the Offline Registry API can be resolved in
  this process, without triggering a `DllNotFoundException` from a lazy-bound
  `OR*` import. Logs a one-time Warning when it is missing.
- **`Get-MsixHeuristicFinding`** now surfaces a loud `OfflineRegistryUnavailable`
  Warning finding (with remediation: run on Windows 10/11, or provision
  `offreg.dll` into the Server Core image's `System32`) instead of returning a
  registry-blind report that looks clean. On hosts where `offreg.dll` is present
  (client Windows, GitHub `windows-latest` CI) behaviour is unchanged.
- If the module ships a bundled `native\offreg.dll`, it is pre-loaded by full
  path so the unqualified `OR*` imports bind to it.

## v0.73.2 - 2026-07-08 — Bugfix: PSF re-injection merge + new PSF release layout

Two PSF fixes surfaced by `Invoke-MsixAutoFixFromAnalysis` in the field, plus
a licensing change.

- **Crash re-injecting PSF (merge mode).** `Add-MsixPsfV2` merges new fixups
  into an existing `config.json` when the package already carries a
  PsfLauncher. The merge branch keyed process entries in an `[ordered]@{}`
  (`OrderedDictionary`) and probed key existence with `.ContainsKey()` — a
  method that only exists on `Hashtable`/`Dictionary`. The call threw
  `[OrderedDictionary] does not contain a method named 'ContainsKey'`. Switched
  to `.Contains()`. Only re-injection reaches this branch, so a regression test
  in `MSIX.MutatorCoverage.Tests.ps1` now injects PSF twice (verified: fails on
  the old code, passes on the fix).
- **New TMurgent PSF release layout.** `Install-MsixPsfBinary` now handles the
  v2026.07.01+ "zip-of-zips" asset (a `ReleasePsf.zip` + `DebugPsf.zip` nested
  inside the downloaded archive) instead of launcher binaries directly. The
  Release payload is expanded, nested archives are removed, the result is
  Authenticode-verified, and a fail-fast `throw` fires if no `PsfLauncher*.exe`
  surfaces. The old flat layout still works. Regression coverage in
  `MSIX.PsfBinaries.Tests.ps1`.
- **License.** The project moved to the source-available
  [PolyForm Shield 1.0.0](LICENSE.md) license — free to use, modify, and
  contribute to (including commercially and internally), with a single carve-out
  against building a competing product. `LicenseUri` added to the manifest;
  `ProjectUri` corrected to this repo.

## v0.73.1 - 2026-07-06 — Bugfix: nested / sparse package handling

Fixes three latent bugs surfaced by `Invoke-MsixAutoFixFromAnalysis` on a
package with a nested sparse shell-extension package (Notepad++-8.9.4.msix),
where the run crashed unless `-IgnoreNestedPackages` was passed.

- **Crash on inner unpack.** `Import-MsixSparseShellExtension` unpacked the
  inner sparse package with MakeAppx, which VALIDATES the manifest during
  unpack. A sparse inner package legitimately references an executable in the
  OUTER package (NppShell's `Executable="notepad++.exe"`), so MakeAppx rejected
  it with `0x80080204`. The inner package is only read, so extraction now uses
  plain zip (no validation gate).
- **8.3 short-path corruption.** The inner temp directory and the shared scan
  workspace were created via `Join-Path` against `$env:TEMP`, which can carry an
  8.3 short segment (`SANDER~1`) while `Get-ChildItem` returns long-form paths.
  The payload-copy relative-path `Substring` then chopped the wrong count and
  mis-filed the inner `AppxManifest.xml` under a corrupt `NN\AppxManifest.xml`
  path inside the outer VFS. `New-MsixWorkspace`, `_MsixResolveScanWorkspace`,
  and the sparse inner dir are now normalized to long-form.
- **Wrong manifest returned.** `Get-MsixManifest` matched `AppxManifest.xml` by
  basename with `-First 1`, so a package carrying a nested manifest could return
  the wrong one. It now matches the archive-ROOT `AppxManifest.xml`, with a
  shallowest-path basename fallback only when no root manifest exists.

Regression coverage in `MSIX.NestedPackage.Tests.ps1`.
## v0.73.0 - 2026-07-06 — Shared runtime frameworks, settings-capable modification packages

The "one Java, patched once, used by forty apps" release (#130) plus the
modification-package completion (#131).

### Shared runtime framework packages (#130)

- **`New-MsixFrameworkPackage`** — builds a `<Framework>true</Framework>`
  package from a runtime folder (JRE, private .NET, Python, shared libraries):
  one servicing point instead of a bundled copy per app.
- **`Add-MsixRuntimeDependency`** — wires a consumer app in one call:
  `<PackageDependency>` plus optional environment wiring (`-Runtime Java` →
  `JAVA_HOME`, `-Runtime DotNet` → `DOTNET_ROOT`, or custom variables with the
  `{frameworkRoot}` token) via PSF EnvVarFixup against the computed
  `WindowsApps` install root (publisher-hash derived; warns that env wiring
  pins the framework version). DLL-based runtimes need no wiring at all —
  the package graph is on the packaged process's DLL search path.
- **`Get-MsixBundledRuntime`** (new scanner, + plural alias) — trait-based
  detection of private JRE/JDK (`bin\java.exe`), .NET (`hostfxr.dll`) and
  Python (`python3*.dll` + `python.exe`) copies, with size accounting.
  Surfaces as a `BundledRuntime` finding; autofix strips the bundled copy and
  wires the framework via the opt-in `-DeduplicateBundledRuntime` +
  `-RuntimeFrameworkName/-MinVersion/-Publisher` (destructive — identity is
  never guessed).

### Modification packages, completed (#131)

- **`New-MsixModificationPackage -RegistryContent`** — modification packages
  now layer SETTINGS, not just files: `HKLM\...`/`HKCU\...` key/value
  hashtables are built into `Registry.dat` / `User.dat` with the module's
  offline-registry (offreg) helpers (REG_SZ / REG_DWORD).
- **`ConvertTo-MsixModificationPackage`** — productize the golden-image
  delta: diffs a vendor package against a customized copy (SHA-256, footprint
  files excluded), stages added/changed files (customized registry hives are
  carried with a review warning), and emits the `uap4:MainPackageDependency`
  package. Returns null with a warning when nothing differs.
- **`Test-MsixDeployment -ModificationPackagePaths`** — the runtime test loop
  installs modification packages after the main app so the layered
  content/settings are part of the probed run (`ModificationsInstalled` on
  the verdict object).
## v0.72.0 - 2026-07-05 — Bundles, resource-PRI regeneration, runtime deployment testing, in-process signing

> *(Source-only: merged to `main` but never published to PSGallery — the
> gallery went 0.71.4 → 0.73.0, which includes everything below.)*

The first feature release beyond post-processing: multi-arch bundles,
localization repair, an automated runtime verification loop, and safe local
signing.

### .msixbundle handling (#125)

- **`New-MsixBundle`** / **`Expand-MsixBundle`** / **`Get-MsixBundleInfo`** —
  MakeAppx bundle/unbundle wrappers + inner-package inventory (name, version,
  architecture, resource language).
- **`Invoke-MsixBundleOperation`** — the bridge that gives *every* existing
  mutator bundle support without per-cmdlet changes: unbundle → run a
  scriptblock per inner package (optionally filtered by `-Architecture`, with
  resource packages passed through) → rebundle → sign, atomically (the original
  bundle is only replaced after a successful repack+sign).

### resources.pri regeneration (#124)

- **`Update-MsixResourcePri`** — regenerates `resources.pri` via makepri
  (Authenticode-verified), repacks and signs. Fixes the root cause behind the
  #109 warning: brand/identity edits on `ms-resource:`-localized packages that
  previously had no runtime effect.
- **`Set-MsixBrandMetadata -RegeneratePri`** — replaces the `ms-resource:`
  reference with the literal value *and* rebuilds the PRI so the displayed
  string actually changes.

### Runtime deployment testing (automated runtime loop)

- **`Test-MsixDeployment`** — installs a signed package into a clean Hyper-V VM
  via PowerShell Direct (no VM networking), launches it through
  `shell:AppsFolder`, and probes liveness (process alive after settle, no WER
  crash, no AppXDeployment errors, optional `-RequireWindow`). Returns a verdict
  object shaped like the other `Test-Msix*` results (bottom-line boolean +
  reasons + event-log artifacts) with optional checkpoint restore. On failure
  the artifacts feed straight into the existing analyze → autofix loop. VM
  interaction is behind a mockable seam; orchestration is unit-tested.

### In-process signing (#17 / #126)

- **`Invoke-MsixSigning -Signer SignerSignEx`** now implemented — the safe
  local-PFX path. The password decrypts only in-process to load the certificate
  into an ephemeral `CurrentUser\My` entry; signtool selects it by thumbprint
  (public), so neither the PFX password nor its path ever appears on a process
  command line (the SignTool `/f /p` weakness). The temporary store entry is
  removed afterward. Explicit `-Signer` now always wins over the SignToolPfx
  parameter-set inference (extends the #77 fail-closed contract).

## v0.71.4 - 2026-07-05 — Manifest feature coverage: services, shell handlers, dependencies, distribution

The v2 review's missing-feature list implemented (issues #108-#119, all but
the #120 niche backlog), wired end-to-end into static analysis and autofix.

### New manifest mutators

- **`Add-MsixService`** (#112) — packaged Windows services (desktop6
  `windows.service` + `desktop6:Service`), auto-adding `packagedServices`
  (+ `localSystemServices` for `-StartAccount localSystem`), SCM
  dependencies, MinVersion floor 19041. MakeAppx validates the service
  executable exists in the package.
- **`Add-MsixShellHandlerExtension`** (#113) — preview / property / thumbnail
  shell handlers (`desktop2:DesktopPreviewHandler` /
  `DesktopPropertyHandler` / `ThumbnailHandler` on an FTA) with the
  registry-free `com:SurrogateServer` class registration in one call.
- **`Add-MsixToastActivator`** (#114) — `windows.toastNotificationActivation`
  + the `com:ExeServer` activator class, so toast clicks re-activate the
  packaged app.
- **`Add-MsixPackageDependency`** (#115) — declare framework dependencies
  (`<PackageDependency>`); well-known Microsoft frameworks get the Publisher
  auto-filled; MinVersion is raised but never lowered.
- **`Set-MsixMutablePackageDirectory`** (#116) — desktop6
  `windows.mutablePackageDirectories` extension + `modifiableApp` capability
  (the OS-native plugin/mod-folder story; gated feature, documented).
- **`Add-MsixFileTypeAssociation`** enriched (#119) — `-Logo`, `-InfoTip`,
  `-OpenIsSafe`/`-AlwaysUnsafe` (EditFlags) and `-Verbs`
  (uap2:SupportedVerbs / uap3:Verb with Parameters).

### Context menus: desktop9 is back as an option (#108)

`Add-MsixLegacyContextMenu -Schema desktop4|desktop9|Both` — desktop4/5
remains the default (Win10 1809+, field-verified); `desktop9` emits the
MS-documented classic-handler shape (also used by commercial packaging tools)
(`windows.fileExplorerClassicContextMenuHandler`, Win11 21H2+, classic
"Show more options" menu, raises MaxVersionTested to 22000); `Both` emits
the two registrations against the same CLSID.

### Distribution (new MSIX.Distribution.ps1)

- **`New-MsixAppInstallerFile`** (#117) — .appinstaller generation with the
  full update policy (OnLaunch / HoursBetweenUpdateChecks / ShowPrompt /
  UpdateBlocksActivation / ForceUpdateFromAnyVersion), identity read from
  the package.
- **`New-MsixModificationPackage`** (#118) — vendor-package customization:
  builds a `uap4:MainPackageDependency` package (no Applications element)
  from a content folder, packs + signs atomically.

### Static analysis / autofix integration

- New scanners: **`Get-MsixServiceEntry`** (packaged-service candidates) and
  **`Get-MsixShellHandlerEntry`** (preview/property/thumbnail handlers) with
  plural aliases.
- `Invoke-MsixInvestigation` now reports the isolation blockers (PSF launcher,
  `windows.comServer`) as static-analysis findings.
- `Invoke-MsixAutoFix` plans/applies: `Add-MsixService`,
  `Add-MsixShellHandlerExtension`, VCLibs via
  `-VcRuntimeAsPackageDependency`, and opt-in isolation via
  `-AddAppIsolation` (with `Remove-MsixPsf` preparation and COM/PSF
  incompatibility guards).

### Niche extension points (#120)

- **`Add-MsixAppExtensionHost`** / **`Add-MsixAppExtension`** — the uap3
  plugin-ecosystem contract pair (host declares contract names; extension
  packages target them; discovery via the AppExtensionCatalog API).
- **`Add-MsixAutoPlayHandler`** — AutoPlay content/device launch actions
  (`windows.autoPlayContent` / `windows.autoPlayDevice`).
- **`Add-MsixShareTarget`** — Share-sheet target (file types, any-file,
  data formats).
- **`Add-MsixFullTrustProcess`** — full-trust companion process for a UWP
  main app (+ auto-added runFullTrust).
- **`Add-MsixPackageCertificate`** — bundles a .cer into the package and
  declares it via the `windows.certificates` package extension (Root / CA /
  TrustedPeople / TrustedPublisher), replacing the capture's certutil step.
- **`Get-MsixPackageCertificateCandidate`** (new scanner, + plural alias) —
  finds shipped-but-undeclared .cer/.crt files; surfaces as a
  `ManifestFix:PackageCertificate` static-analysis finding; autofix declares
  them via the opt-in `-DeclarePackageCertificates`
  (+ `-PackageCertificateStore`, default TrustedPeople — a trust decision is
  never made automatically).

### Signing fail-closed fix (#77)

- `Invoke-MsixSigning -Signer SignerSignEx` now throws the reserved-backend
  error even when `-Pfx`/`-PfxPassword` are supplied. Previously those
  parameters bound the SignToolPfx parameter set, whose set-name inference
  silently overrode the explicit `-Signer` and entered the SignTool path
  (including its command-line password exposure). Explicit `-Signer` now
  always wins; regression test added.

### Fixes & docs

- `Set-MsixBrandMetadata` warns when the target field is pri-localized
  (`ms-resource:` - the displayed value comes from resources.pri) (#109).
- AppIsolation file banner + `Get-MsixIsolationCapability` help corrected for
  the two-mode model; CHANGELOG marks 0.71.1 as source-only (#110).
- Help example ratchet burned to EMPTY: all previously-grandfathered
  functions now carry a `.EXAMPLE` (#111).

## v0.71.3 - 2026-07-05 — Isolation toolkit, module-review fixes, Get-Help repaired

Everything from the full module review (issues #97-#106) plus four product
bugs the new coverage tests caught.

### App isolation toolkit (#103-#106)

- **`Remove-MsixPsf`** (new) — the inverse of `Add-MsixPsfV2`: restores each
  Application's real executable from config.json and strips the PSF payload
  (launcher, runtime, fixup DLLs, config, script wrappers), warning about every
  behaviour that disappears (redirection, env vars, scripts, argument /
  working-directory overrides). Primary use: PSF and AppContainer isolation are
  mutually exclusive, so strip PSF before `Add-MsixAppIsolation` (whose PSF
  warning now points here).
- **`Add-MsixAppIsolation -RemoveComServer`** (new switch, also a pipeline
  config key) — a `windows.comServer` extension is invalid with a partial-trust
  entry point; instead of only throwing, the switch strips the COM server and
  its Explorer context-menu verbs so the package can isolate (losing that menu).
- **`Test-MsixIsolation`** (new) — static mode gives a per-application
  `WouldIsolate` verdict with reasons (entry point, trust level, runFullTrust,
  PSF/comServer blockers, AppSilo MinVersion); runtime mode reads the process
  token (`-ProcessId` / `-PackageFamilyName`) and reports the definitive
  `S-1-15-2` AppContainer SID + integrity level — prompts alone are not proof
  (ASR rules also prompt).
- **`Get-MsixIsolationAdvice`** (new) — feeds ProcMon ACCESS-DENIED rows
  (`Get-MsixProcMonFailure | Get-MsixIsolationAdvice`) into concrete
  suggestions: user-profile denials -> prompt broker / userProfileMinimal,
  network -> internetClient (per mode), ProgramData -> publisher directory,
  HKLM writes -> "needs a code change; no capability grants that".

### Review fixes (#97-#102)

- **#97** `Invoke-MsixPipeline`'s AppIsolation stage still used the obsolete
  capability-only shape (packages did NOT isolate). It now delegates to the
  same core as `Add-MsixAppIsolation` (`_MsixApplyAppIsolation`) with
  `Mode` / `Capabilities` / `AppId` / `RemoveComServer` config keys.
- **#98** `Get-Help` was broken for 62 of 166 exported functions: combined
  `.PARAMETER A / B` tags and description lines starting with `.msix` (parsed
  as unknown help directives) make PowerShell reject the whole help block.
  All fixed; a new help contract test keeps it that way.
- **#99/#100** EXAMPLES.md isolation recipe rewritten for the two-mode API;
  README + TEST-PLAN Scenario 1 corrected from desktop9 to the implemented
  com + desktop4/desktop5 context-menu pattern.
- **#101** NoSign contract sweep is now dynamic over every `-SkipSigning`
  cmdlet (the static list had missed the isolation cmdlets) and also asserts
  `-WhatIf`; approved-verb + Verb-MsixNoun guards added to the module contract.
- **#102** Coverage-map debt burned to EMPTY: 19 behavioural tests added; the
  4 network toolchain updaters moved to a documented permanent exclusion.

### Bugs found by the new coverage tests (all fixed)

- `Add-MsixFontExtension` emitted `windows.sharedFonts` under
  Package/Extensions; the schema requires Application/Extensions (MakeAppx
  C00CE014) — the cmdlet could never produce an installable package.
- `Add-MsixStartMenuFolder` wrote a bare `VisualGroup` attribute, which
  MakeAppx rejects. Per MS Learn the element must become `uap3:VisualElements`
  (unprefixed `VisualGroup` attribute); also warns that a Start-menu folder
  only materialises with >= 2 apps sharing the group.
- `Add-MsixSplashScreen` used `Split-Path -LiteralPath ... -Parent` — an
  unresolvable parameter-set combination, so the cmdlet always threw.
- `Add-MsixPsfV2` / `New-MsixPsfConfig` rejected an empty `-Fixups` array,
  making script-only PSF injection (`Add-MsixStandardScript`) impossible.
- `_MsixGetOrCreateApplicationExtensions` broke on its documented
  empty-AppId ("first application") path.

### Rename

- `Invoke-MsixSelfSignAndDebug` -> **`Invoke-MsixSelfSign`** (it only signs; it
  never attached a debugger). The old name remains as an exported alias. Note:
  it does NOT rewrite the manifest Publisher — it generates a cert matching the
  existing one; use `Update-MsixSigner` to change the publisher.

## v0.71.1 - 2026-06-09 — App isolation that actually isolates (partial-trust / AppContainer)

> *(Source-only: this version was merged to `main` but never published to
> PSGallery — the gallery went 0.71.0 → 0.71.3, which includes everything
> below.)*

The v0.71.0 isolation work emitted the `uap18` appSilo attributes but kept
`EntryPoint="Windows.FullTrustApplication"` and `runFullTrust` — and the
full-trust entry point hard-requires `runFullTrust`, which keeps the process
full-trust. Result: packages "isolated" by v0.71.0 still ran full-trust
(Medium integrity, no `S-1-15-2` AppContainer SID). Verified on a real 25H2
host: a perfectly-formed v0.71.0 package never entered an AppContainer.

**Root cause + fix.** The AppContainer boundary is the `TrustLevel="appContainer"`
attribute, and to reach it a packaged Win32 app must use
`EntryPoint="Windows.PartialTrustApplication"` and **drop `runFullTrust`** (per
the MSIX AppContainer guidance, https://learn.microsoft.com/windows/msix/msix-container).
`Add-MsixAppIsolation` now does exactly that, and a minimal probe built this way
**provably isolates** (token shows an `S-1-15-2` AppContainer SID; `C:\` access
is denied).

### `Add-MsixAppIsolation` reworked — two modes

- **AppContainer (default)** — GA `packagedClassicApp` AppContainer
  (`uap10:TrustLevel="appContainer"` + `uap10:RuntimeBehavior="packagedClassicApp"`,
  `EntryPoint="Windows.PartialTrustApplication"`, no `runFullTrust`). Ungranted
  access is denied. `-Capabilities` are standard package capabilities (default:
  none).
- **AppSilo** (`-Mode AppSilo`) — the preview Win32 App Isolation silo
  (`uap18:RuntimeBehavior="appSilo"` + `uap18:EntryPoint="Isolated.App"` +
  `isolatedWin32-*` broker capabilities), layered on the same partial-trust
  AppContainer base; raises `Windows.Desktop` MinVersion to 10.0.26100.0.
  `-Capabilities` are `isolatedWin32-*` / device caps (default:
  `isolatedWin32-promptForAccess`).

`runFullTrust` is now **always removed** (it's incompatible with AppContainer and
the partial-trust entry point doesn't require it). The obsolete
`-RemoveRunFullTrust` / `-KeepRunFullTrust` switches are gone.

### Things that block isolation (now detected)

- **PSF** (`PsfLauncher*.exe` entry point) — warns; PSF injects fixup DLLs the
  AppContainer blocks.
- **`windows.comServer` extensions** (e.g. a COM shell context-menu like NppShell)
  — throws: that extension is invalid with a partial-trust entry point. Strip the
  comServer + its `desktop4:FileExplorerContextMenus` first.

### `Remove-MsixAppIsolation`

Restores `EntryPoint="Windows.FullTrustApplication"` + `runFullTrust` and strips
the uap10/uap18 isolation attributes and `isolatedWin32-*` capabilities — i.e.
returns the package to a normal full-trust packaged app.

### Docs

README Win32 App Isolation section and TEST-PLAN Scenario 6 rewritten for the
partial-trust model; the incorrect "Insider-only" runtime claim from v0.71.0
corrected (the feature ships on GA 24H2/25H2).

## v0.71.0 - 2026-06-09 — Win32 App Isolation, security hardening, offreg scanning & test infrastructure

### Win32 App Isolation — now writes a manifest that actually isolates

- **`Add-MsixAppIsolation` emits the attributes that enable isolation, not just
  the capability.** It previously added an `isolatedWin32-*` `rescap:Capability`
  and nothing else — which does not isolate anything. It now writes, per the MS
  Learn packaging guidance, the `uap18` attributes on each `<Application>`
  (`EntryPoint="Windows.FullTrustApplication"`, `uap18:EntryPoint="Isolated.App"`,
  `uap18:TrustLevel="appContainer"`, `uap18:RuntimeBehavior="appSilo"`), declares
  the `uap18` namespace (and adds it to `IgnorableNamespaces`), and **raises the
  `Windows.Desktop` `TargetDeviceFamily` MinVersion to 10.0.26100.0** — isolation
  only engages when the package targets 24H2, so the package will no longer
  install on older Windows. (#91, #92)
- **`runFullTrust` is retained, by design.** The isolated app keeps the
  `Windows.FullTrustApplication` entry point, and the AppxManifest schema
  *requires* `runFullTrust` for that entry point (MakeAppx rejects the package
  with `0x80080204` otherwise). So `runFullTrust` and isolation are required
  *together*, not mutually exclusive; isolation is enforced by the `uap18`
  appContainer/appSilo attributes. `-RemoveRunFullTrust` / `-KeepRunFullTrust`
  switches added for control. (#91)
- **COM context menus under isolation:** when the package has a
  `windows.comServer` / `FileExplorerContextMenus` extension,
  `isolatedWin32-shellExtensionContextMenu` is auto-added so the menu keeps
  working inside the AppContainer. (#91)
- **PSF packages are detected and warned about.** A package whose entry point is
  `PsfLauncher*.exe` cannot be isolated — PSF injects fixup DLLs into the target
  process, which AppContainer blocks — so `Add-MsixAppIsolation` now warns
  clearly instead of silently producing a non-isolating package. (#93)
- **`Remove-MsixAppIsolation`** now also strips the `uap18` attributes, fully
  reversing `Add`. (#91)
- **`Get-MsixIsolationCapability`** rebuilt against the MS Learn supported-
  capabilities page: returns rich objects (`Name` / `ElementType` /
  `Description`), the full documented `isolatedWin32-*` set, and device
  capabilities (`microphone`, `webcam`) emitted as `<DeviceCapability>`. Fixed an
  `OrderedDictionary.ContainsKey` runtime error in `Add-MsixAppIsolation` (it's
  `.Contains()`, not `.ContainsKey()`). (#85, #86)
- **`Import-MsixSparseShellExtension`** resolves a bare nested-package filename
  by searching the unpacked package, and skips gracefully (a warning, not a
  throw) when the nested package is absent — so `Invoke-MsixAutoFixFromAnalysis`
  no longer aborts mid-run on a `NestedPackage` finding. (#94)

> **Runtime note.** (Superseded by v0.71.1 — see below.) This release kept
> `EntryPoint="Windows.FullTrustApplication"` + `runFullTrust`, which kept the
> process full-trust, so packages built by this version do **not** actually
> isolate. v0.71.1 fixes the model (partial-trust entry point + drop
> `runFullTrust`). The earlier claim that the feature is "Insider-only" was
> incorrect — Win32 App Isolation ships on GA 24H2/25H2.

### Test infrastructure & repo

- **Real-MSIX integration harness** (`Build-MsixTestFixture` + a dedicated CI
  job) packs genuine `.msix` fixtures via MakeAppx, enabling end-to-end
  integration tests for the mutating cmdlets instead of mock-only coverage.
  (#61, #87)
- **Pester suite restructured** by cmdlet-family + cross-cutting contract;
  issue/version-named test files dissolved into feature-named homes; a
  coverage-map guardrail asserts every exported `Add`/`Remove`/`Set`/`Update`
  mutator is actually *invoked* by a test (the gap that let the
  `.ContainsKey()` bug ship). `CONTRIBUTING.md` gained function-authoring
  conventions (approved verbs, comment-based-help skeleton, per-function test
  rule). (#88, #89)
- `.gitignore` added for generated test artifacts; `actions/checkout` bumped to
  v6 (Node 24); CI parse-check gate so a syntactically broken module fails lint
  rather than Pester. (#90)

### Bug fixes

- **Mutator scriptblocks could not resolve module-private functions.**
  `Remove-MsixShellRegistryArtifact` (and the `StripLegacyShellRegistry`
  auto-fix stage that calls it) threw `_MsixOpenOfflineHive is not recognized`
  at runtime: the `-Mutator` scriptblock is defined in one module file but
  invoked from `_MsixMutatePackage` in another, and under some module-load
  conditions the block lost its module session affinity so module-private
  offreg helpers were unresolvable. `_MsixMutatePackage` and
  `Invoke-MsixManifestTransform` now rebind the scriptblock to the module
  session state (`NewBoundScriptBlock`) before invoking it, so private helpers
  always resolve. The shell-registry mutator path was previously only covered
  by export/`-WhatIf` tests (which skip the mutator body); an end-to-end
  regression test now runs it against a real packed `Registry.dat`.
- **#80 — folder context menus (e.g. 7-Zip) were missing.** The shell
  context-menu scanner only walked the `*`, `Directory`, `Directory\Background`
  and `AllFilesystemObjects` shell classes, so handlers registered under the
  `Folder` class (which 7-Zip uses) were never detected. Added `Folder` and
  `Drive` to the scanned targets, and widened the `-FileTypes` validation on
  `Add-MsixLegacyContextMenu` / `Add-MsixFileExplorerContextMenu` to accept the
  container item-types the shell uses (`Folder`, `Directory\Background`,
  `DesktopBackground`, `AllFilesystemObjects`, `Drive`).
- **#81 — MakeAppx schema failure on install-dir plugin folders.**
  `Invoke-MsixAutoFixFromAnalysis` passed install-relative VFS paths (e.g.
  `VFS\ProgramFilesX64\7-Zip\Lang`) to `virtualization:ExcludedDirectory`, but
  that element's schema only accepts `$(KnownFolder:Name)[\subpath]` tokens, so
  MakeAppx aborted with `error C00CE169 … violates pattern constraint`. The
  PluginDirectory autofix now redirects install-dir folders via PSF
  FileRedirection (the mechanism that can express them) and only feeds valid
  KnownFolder tokens to `-ExcludedDirectories`. As defence-in-depth,
  `Set-MsixFileSystemWriteVirtualization` now validates each excluded directory
  against the KnownFolder pattern and skips (with a warning) any that can't be
  expressed, so it can never again emit a manifest MakeAppx rejects.

### Security / robustness fixes (post-review)

- **#55 — download integrity (opt-in, out-of-box safe).** Two configurable
  integrity controls, both empty by default so the module works out of the box:
  - `_MsixDownloadFile` gains an optional `-ExpectedSha256`; when supplied the
    download is hashed and a mismatch throws (the partial file is deleted). It
    is threaded through `_MsixInstallArchiveTool`, `Install-MsixMgr`, and
    `Update-MsixMgr`. The observed SHA-256 is logged on every pinned download so
    operators can capture a known-good value. A new `$script:MsixMgrKnownSha256`
    constant (empty by default) lets you pin msixmgr — which is unsigned upstream
    (microsoft/msix-packaging#710) — for every call in one place.
  - `signers.json` entries may now carry an optional `thumbprint`; when present,
    `_MsixVerifyAuthenticode` requires the signer's thumbprint to match exactly
    for that matching publisher entry, closing the CN-prefix-only gap (a hostile
    `CN=Microsoft Corporation, O=Evil` cert). Prefix-only entries keep working
    unchanged even when another publisher is pinned.

### Features

- **#17 — `SignerSignEx` backend reserved (API only).** `Invoke-MsixSigning
  -Signer` now accepts `SignerSignEx`, intended for a future
  `mssign32!SignerSignEx2` P/Invoke backend that keeps the PFX password off the
  command line. The implementation is deliberately NOT shipped yet — it is
  security-critical Win32 interop that must be validated on Windows against a
  real code-signing certificate first — so the value currently throws a clear
  "not yet implemented" error rather than risk producing improperly-signed
  packages. Existing backends are unchanged.

- **#18 — nested-tree accelerator YAML (safe parser).** New
  `ConvertFrom-MsixAcceleratorYaml` parses accelerator YAML from a string with
  support for indentation-based nested maps and block lists (so accelerators can
  declare structured `RemediationApproach` trees), in addition to the original
  top-level scalars and inline lists. `ConvertFrom-MsixYamlAccelerator -Path`
  becomes a thin file wrapper over it. It remains a hand-rolled, value-only
  recursive-descent parser: every leaf is a `[string]`/`[string[]]`, containers
  are `[hashtable]`/`[object[]]`, and it never instantiates types — YAML type
  tags (`!!...`), anchors/aliases (`&`/`*`), and multi-document markers are inert
  text or ignored, so hostile accelerator files cannot execute code. Tabs in
  indentation are rejected with a clear error.

### Performance

- **#58 — unpack the package once per analysis run.** Each read-only scanner
  used to unpack the whole package independently, so a single
  `Get-MsixHeuristicFinding` unpacked it ~14 times (and `Get-MsixStaticAnalysis`
  ~15). All 14 scanners (`Get-Msix*Candidate` / `*Entry` / `*Hint` /
  `Get-MsixVcRuntimeReference`) now accept an optional `-WorkspacePath`; when
  supplied they reuse a pre-unpacked directory and skip their own unpack/cleanup
  (direct callers are unaffected — they still unpack on demand). New
  `_MsixResolveScanWorkspace` helper. `Get-MsixHeuristicFinding` unpacks once
  and threads the shared workspace to every scanner, so a full sweep now unpacks
  exactly once (a `Get-MsixStaticAnalysis` run drops from ~15 to 2). A mock-based
  unit test asserts the single-unpack invariant.

### Testing

- **#61 — real-MSIX integration tests.** New `MSIX.Tests/Build-MsixTestFixture.ps1`
  synthesizes a genuine `.msix` at test time (MakeAppx via `Get-MsixToolsRoot`)
  from a declarative spec — multi-TDF manifests, extra VFS files, optional
  self-sign — so integration tests exercise the real unpack/scan/repack paths
  instead of mocks. `MSIX.Integration.Tests.ps1` (tag `Integration`) covers a
  pack→read-manifest round-trip, the multi-TDF `MaxVersionTested` bump (#57) on
  a real package, and a heuristic-scan smoke test (a guard point for the #58
  unpack-once refactor). A dedicated CI `integration` job provisions the SDK
  toolchain and runs the tag; tests skip loudly when the toolchain is absent
  (e.g. non-Windows dev boxes) rather than giving false confidence.

### Security / robustness fixes (post-review)

- **#54 — Authenticode-verify resolved SDK tools (binary-planting).**
  `Get-MsixToolsRoot` discovers `signtool.exe` / `MakeAppx.exe` by env override,
  parent-walk, or Windows SDK glob and then executes them (signtool signs the
  output package), but only the module's own downloader verified its binaries.
  Every resolved tools root — however found, including an explicit
  `MSIX_TOOLS_PATH` / `Set-MsixToolsRoot` — is now Authenticode-verified
  fail-closed against the trusted-publisher allowlist before it is cached or
  used. An `MSIX_SKIP_TOOL_VERIFICATION` env var bypasses the check (with a loud
  warning) for offline / air-gapped agents where CRL/OCSP chain checks can't
  complete. msixmgr is unaffected — it resolves via its own path and keeps its
  documented unsigned/preview exception (microsoft/msix-packaging#710).
- **#53 — AzureSignTool no longer handles a raw client secret.** `Invoke-MsixSigning
  -Signer AzureSignTool` previously accepted `-KeyVaultClientSecret` and passed
  it as `--azure-key-vault-client-secret` on the process command line
  (WMI-readable). Since this module runs in arbitrary consumer sessions whose
  Azure auth context it does not own, it now passes **no** credential material:
  the `-KeyVaultClientSecret` parameter is removed and the module sets no
  `AZURE_*` environment variables. AzureSignTool authenticates via its
  DefaultAzureCredential chain (managed identity, `az login`, Visual Studio /
  VS Code sign-in, or `AZURE_*` env vars the consumer has set). `-KeyVaultTenantId`
  / `-KeyVaultClientId` remain as non-sensitive scoping hints. **Breaking:**
  callers passing `-KeyVaultClientSecret` must instead set `AZURE_CLIENT_SECRET`
  (+ tenant/client id) in their environment, or use a managed identity.

- **#56 — Run-key scan hardening.** `Get-MsixRunKeyEntry` previously decoded the
  entire Registry.dat / User.dat as a UTF-16 string and ran an unbounded regex
  over it — vulnerable to ReDoS / memory blow-up on a hostile hive, with both
  false positives (matches in binary noise) and false negatives (non-aligned
  strings). It now parses the hives with offreg.dll and enumerates the values
  under `…\CurrentVersion\Run`, returning `Name`/`Command` alongside the
  existing `Hive`/`Match`. New `_MsixOfflineEnumValueNames` helper.

### Security fixes (release-blocking)

- **#49 — template injection.** `_MsixRenderTemplate` substituted parameter
  values into the bundled `templates/*.tmpl` with a raw `String.Replace`. Every
  placeholder lives inside a single-quoted PowerShell literal, so a value
  containing `'` broke out and injected arbitrary code into the generated —
  and subsequently code-signed — startup script. Values now have embedded
  single quotes doubled before substitution.
- **#50 — XXE in `Invoke-MsixManifestTransform`.** The exported transform
  re-parsed string input with a raw `[xml]` cast (default resolver + DTD
  enabled), bypassing `_MsixLoadXmlSecure`. String input now routes through the
  hardened loader (DTD prohibited, no external entity resolution).
- **#51 — Zip-Slip in `_MsixExpandZip`.** .NET's `ZipFile.ExtractToDirectory`
  does not sanitise entry names; a malicious third-party archive could write
  outside the destination. Each entry's resolved path is now validated against
  the destination root before extraction.
- **#52 — TLS floor.** The module now raises `ServicePointManager.SecurityProtocol`
  to TLS 1.2+ at import so PS5.1 hosts no longer negotiate TLS 1.0/SSL3 for
  toolchain downloads.

## v0.70.6 - Atomic pack-sign hardening + heuristics refactor (#34, #35, #36, #37, #38)

### Correctness fixes (post-v0.70.5 review)

- **#34 — atomic pack-sign-move in `Add-MsixCapability` + `Remove-MsixUninstaller-
  Artifact`**. Both functions used to pack straight to `$PackagePath` and then
  sign; a signing failure left the user with an unsigned modified copy of
  their signed package. Both now pack to a scratch path, sign at the scratch,
  and `Move-Item` to the target only on success. `-UnsignedOutputPath`
  preserves the scratch on signing failure for inspection. The other two
  mutators (`Remove-MsixUpdaterArtifact`, `Remove-MsixShellRegistryArtifact`)
  were already atomic.
- **#35 — `Compare-MsixTrace.Summary` undercount fix**. Surfaces
  `ResolvedRowCount` / `PersistedRowCount` / `IntroducedRowCount` alongside
  the categorised finding counts. `ConvertFrom-MsixTraceToFinding` only maps
  paths under System32 / WindowsApps / HKLM / `LoadLibrary*` failures;
  regressions on any other path used to silently disappear from the summary.
  A `Write-MsixLog Warning` fires when `IntroducedRowCount > IntroducedCount`
  so the asymmetry is visible at runtime.

### Refactors (no public API change)

- **#36 — toolchain installer scaffolding**. New `_MsixInstallArchiveTool` +
  `_MsixUpdateToolByAge` helpers collapse six near-identical installers
  (Procmon, DebugView, msixmgr) and four age-based updaters (Procmon,
  DebugView, msixmgr, AppRuntime) into thin wrappers. Bespoke installers
  with version-aware idempotency (`Install-MsixPsfBinary`,
  `Install-MsixSdkTool`, `Install-MsixAppRuntime`) remain self-contained.
  msixmgr's Authenticode opt-out is preserved (upstream signing is broken;
  see microsoft/msix-packaging#710) and surfaces a `Write-Warning`.
- **#37 — `_MsixMutatePackage` helper**. Lives in `MSIX.Pipeline.ps1`. All
  four heuristic mutators (`Add-MsixCapability`, `Remove-MsixUninstaller-
  Artifact`, `Remove-MsixUpdaterArtifact`, `Remove-MsixShellRegistry-
  Artifact`) delegate to it. The atomic pack-sign-move pattern from #34 is
  now enforced by construction — a future mutator that bypassed the helper
  would have to redefine its own scratch + sign block, which the WhatIf
  regression guard forbids.
- **#38 — split `MSIX.Heuristics.ps1`** (2764 lines) into three files:
  - `MSIX.Scanners.ps1` — read-only `Get-Msix*Candidate` / `*Entry` /
    `HeuristicFinding` family + offline-registry path helpers.
  - `MSIX.PackageMutators.ps1` — `Add-MsixCapability`, `Remove-Msix*Artifact`,
    `Add-MsixSplashScreen`, `Update-MsixPackageVersion`, plus
    `$script:KnownCapabilities` + `Get-MsixKnownCapability`.
  - `MSIX.AutoFix.ps1` — `Invoke-MsixAutoFix` + `Invoke-MsixAutoFixFromAnalysis`.

  All ten plural-noun back-compat aliases (`Get-MsixUninstallerCandidates`,
  `Get-MsixHeuristicFindings`, etc.) carried forward. Six test files
  updated to track the new file paths.

### Subtle behaviour change

- `Update-MsixMgr` now previews `Update msixmgr` uniformly under `-WhatIf`
  instead of `Install missing msixmgr` / `Refresh msixmgr` depending on
  state. Matches the pattern already used by `Update-MsixProcMon` /
  `Update-MsixDebugView` / `Update-MsixAppRuntime`.

### Quality bar

- Pester (PowerShell 7): **364 pass / 0 fail / 1 skip** (was 351 in v0.70.5;
  +13 new regression guards covering atomic semantics, raw-row counts, and
  the helper-pattern contract).
- PSScriptAnalyzer (scoped to MSIX module, Error+Warning): **0 findings**.

## v0.70.5 - Tier-2 remediation orchestration (#30 + #31 + #32)

- Compare-MsixTrace (#31): before/after correlation of two runtime trace
  captures (DebugView .log/.txt or ProcMon .pml). Classifies failure rows
  as Resolved / Persisted / Introduced via (Function x Path x Result)
  match key. `-Sarif` emits a 3-run SARIF 2.1.0 document so regressions
  surface as errors and fixes surface as notes.
- New/Export/Import/Test/Invoke-MsixRemediationPlan (#32): serialise a
  remediation plan to YAML, route through change-control, replay
  deterministically against a later build. Strict cmdlet-safety guard
  (only MSIX module cmdlets in appliedFixes), identity + SHA-256
  fingerprint drift detection, single-sign-at-end semantics. YAML
  emitter/parser is dependency-free and scalar-only (same security
  stance as the accelerator YAML).
- Invoke-MsixAutoFixLoop (#30): multi-pass remediation pipeline.
  Per-pass artefacts under `$env:TEMP\msix-autofix-loop-<runId>\pass-N\`,
  optional Compare-MsixTrace integration for the NoRegressions stop
  condition, MinConfidence gate from the evidence model, signs once at
  the end. Closes the loop on chained MSIX issues where fixing one
  problem reveals the next.
- PowerShell 5.1 compatibility: removed null-coalescing operator (??)
  from Merge-MsixFinding and Invoke-MsixAutoFixLoop. Stripped em-dashes
  from string literals in the new files - UTF-8 byte 0x94 was being
  read as a curly double-quote terminator under CP-1252 in Windows
  PowerShell 5.1 (no BOM by default).
- Pester: 351 pass / 0 fail / 1 skip on PowerShell 7 (27 new tests for
  the Tier-2 features). PSScriptAnalyzer (scoped to MSIX module): 0
  findings.

## v0.70.4 - Tier-1 evidence model + PSSA cleanup

- Unified evidence model + confidence scoring (#29). New
  MSIX.Evidence.ps1 with New-MsixFinding / Add-MsixEvidence /
  Merge-MsixFinding / Get-MsixFindingConfidence /
  ConvertTo-MsixFinding / ConvertTo-MsixLegacyFinding.
- Invoke-MsixAutoFixFromAnalysis: new -MinConfidence gate (default 0.85).
  Legacy findings without EvidenceItems are treated as confident so the
  migration is incremental.
- SARIF emitter passes evidenceItems[] + confidence through to
  result.properties when populated.
- PSSA: Get-MsixManifestApplication gets per-parameter-set OutputType +
  XmlNode[] return-site casts; Get-MsixRequiredAppRuntimeChannel returns
  [string[]]; trailing whitespace stripped from Recommendations test.
  Scoped PSSA findings: 0. Pester: 325 / 0 / 1.
- Closes #28, #29.

## v0.70.0
See `MSIX.psd1` (PrivateData.PSData.ReleaseNotes) for the v0.70.0 notes.

## v0.14.0 - Multi-channel WindowsAppRuntime, DebugView auto-install, HTML/JSON reports

Three real-world sandbox failures fixed.

1. WindowsAppRuntime version pinning. Notepad 8.9.x declares
   <PackageDependency Name="Microsoft.WindowsAppRuntime.1.4" .../> but
   we were only installing the 1.6 channel, so the sandbox install died
   with HRESULT 0x80073CF3. v0.14 keeps a per-channel cache (1.4 / 1.5 /
   1.6 by default) and the sandbox bootstrap installs EVERY .exe found
   in C:\msix-runtime\ on first launch.

   New:
     Get-MsixRequiredAppRuntimeChannel  - parse manifest dependencies
     Install-MsixAppRuntime -Channels   - download per-channel installers
                                          (filename has the channel suffix
                                          so they live side-by-side)
     New-MsixSandboxConfig auto-detects required channels from the
     manifest before generating the .wsb and caches whatever's missing.

2. DebugView auto-install. The Sysinternals DebugView zip is separate
   from ProcessMonitor.zip, so Start-MsixDebugSession was logging
   "DebugView not found" even after Initialize-MsixToolchain. v0.14
   adds:
     Install-MsixDebugView, Update-MsixDebugView, Get-MsixDebugViewVersion
     Initialize-MsixToolchain pulls DebugView too (-Skip DebugView to omit)
     Resolve-MsixDebugViewPath now looks in $ToolsRoot\debugview\ first
     Start-MsixDebugSession -LaunchDebugView auto-downloads on miss

3. Structured debug reports. report.txt was unreadable - PowerShell
   Format-List on nested objects rendered Findings as @{Sev=...;Cat=...}
   strings. v0.14 writes:
     report.json   - full structured data (Findings + SuggestedFixups
                     + RecommendedCommands + ProcMonLog), Depth=12
     report.html   - standalone single-file HTML with sortable Findings
                     table, severity colour coding, embedded code block
                     of recommended commands, dark-mode aware CSS.
     recommended-commands.ps1 - unchanged, still the copy-paste path.
   Old report.txt is retired.

   New cmdlet ConvertTo-MsixReportHtml renders any
   Get-MsixCompatibilityReport result to a self-contained HTML page.

## v0.13.0 - Alias collision fix, sandbox runtime, self-signed cert flow

Bug fixes:
- Removed 5 self-aliasing backward-compat entries that broke their own
  functions: update-MsixSigner, new-MsixPsfJson, add-MsixAlias,
  remove-MsixStartMenuEntry, add-MsixStartMenuFolder. PowerShell is
  case-insensitive, so Set-Alias from 'name' to 'Name' shadows the function
  and `Get-Command Name` started returning the alias instead of the
  function. AliasesToExport in this manifest is now down to the four that
  legitimately differ from their target names.

Architecture:
- Public package-operation functions moved out of MSIX.psm1 into a dedicated
  MSIX.Functions.ps1, matching the per-area sub-module convention used by
  the rest of the project. The root .psm1 is now just dot-source loader +
  Export-ModuleMember.

New: Sandbox-ready Windows App Runtime + DesktopAppInstaller cache
- Install-MsixAppRuntime / Update-MsixAppRuntime / Get-MsixAppRuntimeVersion
  cache the DesktopAppInstaller msixbundle (https://aka.ms/getwinget) and
  the Windows App Runtime installer EXE under $ToolsRoot\runtime\. Default
  Win11 Sandbox lacks both and silently fails to install MSIX packages
  until they're present.
- Initialize-MsixToolchain now downloads them too (skip with -Skip Runtime).
- New-MsixSandboxConfig maps the runtime cache into the sandbox at
  C:\msix-runtime\ and the bootstrap script runs the .exe + Add-AppPackage
  of the bundle before installing the target .msix.

New: Self-signed certificate flow (Start-MsixSandbox -AutoSign)
- Test-MsixSignature reports whether a package needs self-signing to install
  in a clean sandbox (NotSigned / HashMismatch / Incompatible / UnknownError).
- New-MsixSelfSignedCertificate creates a cert whose Subject EXACTLY
  matches the manifest's Publisher attribute (mismatch triggers signtool
  0x8007000B), exports PFX + public .cer, returns the paths.
- Invoke-MsixSelfSignAndDebug: end-to-end self-sign helper.
- Start-MsixSandbox -AutoSign auto-generates the cert when needed, signs
  the package, and the sandbox bootstrap installs the .cer into
  LocalMachine\Root + TrustedPeople before installing the package.
- New-MsixSandboxConfig -CertPath: bring your own .cer if you have one.

## v0.11.0 - Connect-the-dots autofix, more detection, -NoSign, polymorphic Get-MsixManifest

Bug fixes:
- Get-MsixManifest now accepts a .msix / .appx / .msixbundle path and
  extracts the AppxManifest.xml on the fly (it used to do
  Get-Content -Raw on the binary archive). It also accepts a folder
  containing AppxManifest.xml. Existing direct-XML-path callers still work.
- Remove-MsixUninstallerArtifacts now ALSO strips Uninstall\<key> entries
  from Registry.dat (the package's virtualized HKLM). Requires admin
  (reg.exe load); a clear warning is emitted if not elevated. -KeepRegistry
  brings back the old "files only" behaviour.

New features:
- -NoSign alias on every editing cmdlet, paralleling -SkipSigning
  (Add-MsixPsfV2, Add-MsixCapability, Set-MsixFileSystemWriteVirtualization,
  Add-MsixVcRuntimeBundle, Add-MsixStartupTask, ... 19 cmdlets).
- Invoke-MsixAutoFixFromAnalysis: takes the report from
  Invoke-MsixInvestigation and runs the right fixer for every finding,
  signing once at the end. -DryRun shows the plan. Maps:
    UninstallerArtifact                -> Remove-MsixUninstallerArtifacts
    VcRuntime                          -> Add-MsixVcRuntimeBundle
    ManifestFix:FileSystemWriteVirt..  -> Set-MsixFileSystemWriteVirtualization
    ManifestFix:RegistryWriteVirt..    -> Set-MsixRegistryWriteVirtualization
    ManifestFix:StartupTask            -> Add-MsixStartupTask
    ManifestFix:LoaderSearchPathOver.. -> Add-MsixLoaderSearchPathOverride
    FileRedirectionFixup               -> Add-MsixPsfV2 (PSF)
  -PreferManifestOverPsf (default $true) avoids double-fixing the same symptom.

- New PSF typed builders (round out the catalogue):
    New-MsixPsfDynamicLibraryConfig    DLL name -> package-relative path
    New-MsixPsfWaitForDebuggerConfig   diagnostic; remove before shipping

- Three new auto-detectors (read-only):
    Get-MsixFontCandidates             find .ttf/.otf/.ttc shipped in package
    Get-MsixDesktopShortcutCandidates  find .lnk under VFS\Common Desktop
    Get-MsixCapabilityHints            guess capabilities from PE imports
    Get-MsixUninstallRegistryEntries   list Uninstall\* keys in Registry.dat

- Three new manifest fixers:
    Add-MsixFontExtension              register fonts via uap4:SharedFonts
    Set-MsixBrandMetadata              bulk DisplayName / PublisherDisplayName
                                       / Description / Logo (with optional
                                       -ApplyToApplications fan-out)
    Remove-MsixDesktopShortcuts        strip .lnk from VFS\Common Desktop

Get-MsixHeuristicFindings (and therefore the unified report) now surfaces:
  - SharedFonts not registered for shipped fonts
  - Desktop shortcuts in package
  - Capability hints from PE imports
  - Uninstall registry leftovers
which all flow through Invoke-MsixAutoFixFromAnalysis automatically.

## v0.10.0 - Manifest-only fixers (alternatives to PSF)

The AppX manifest schema has matured a lot since PSF was first written.
Several runtime issues that PSF traditionally addressed via DLL injection
can now be fixed by adding the right manifest extension - faster at runtime,
no foreign DLLs in the package, and survives Windows updates more cleanly.

This release exposes all of them as PowerShell cmdlets, with idempotent
namespace registration and automatic MaxVersionTested bumps.

  Set-MsixFileSystemWriteVirtualization      desktop6   Win10 19041+
      Per-user redirection of writes to the install dir.
      Manifest alternative to PSF FileRedirectionFixup / MFRFixup.

  Set-MsixRegistryWriteVirtualization        desktop6   Win10 19041+
      Per-user redirection of HKLM writes.
      Manifest alternative to RegLegacyFixups Hklm2Hkcu.

  Set-MsixInstalledLocationVirtualization    uap10      Win10 19041+
      Like FileSystemWriteVirtualization but with explicit update-time
      policy (ModifiedItems / DeletedItems / AddedItems = keep|reset).

  Add-MsixLoaderSearchPathOverride           uap6       Win10 17134+
      Up to 5 additional package-relative DLL search paths.
      Manifest alternative to DynamicLibraryFixup for the simple case.

  Add-MsixFirewallRule                       desktop2   Win10 15063+
      Firewall rule that's installed/removed alongside the package.

  Add-MsixProtocolHandler                    uap        always
      Register a custom URL scheme (e.g. contoso://).

  Add-MsixFileTypeAssociation                uap        always
      Register a ProgID-style FTA inside the manifest. The host-side
      RegisterFileAssociation script template is now mostly redundant.

  Add-MsixStartupTask                        uap5       Win10 15063+
      Modern, manifest-native autostart entry. Properly fires for packaged
      apps, where HKLM\Run keys do not.

Get-MsixHeuristicFindings now surfaces these as alternatives:
  - "package writes to install dir AND no FileSystemWriteVirtualization"
  - "package writes to HKLM AND no RegistryWriteVirtualization"
  - "Run keys present AND no windows.startupTask"
  - "DLL load failures AND no LoaderSearchPathOverride"

Namespace registry extended: uap5, uap6, uap10, desktop2, desktop6.

## v0.9.2 - Bug fixes for the SDK tools installer

- Install-MsixSdkTools no longer fails on the .nupkg extension. Switched to
  System.IO.Compression.ZipFile.ExtractToDirectory which extracts any
  zip-format archive regardless of its filename. Expand-Archive only honours
  ".zip" — that was an oversight.
- Get-MsixToolsRoot error message uses ASCII dashes so it renders correctly
  on the default Windows console codepage (was emitting U+2014 em-dash that
  showed up as garbage on cp1252 / OEM consoles).
- New private helper _MsixExpandZip used by other zip-extraction call sites
  for consistency.

## v0.9.1 - SDK tools auto-installer (no more manual MakeAppx hunt)

Fixes the UX regression when the module is loaded without a sibling toolchain
folder ("MakeAppx.exe not found …" with no actionable path forward).

- Install-MsixSdkTools / Update-MsixSdkTools / Get-MsixSdkToolsVersion —
  fetches Microsoft.Windows.SDK.BuildTools from NuGet and lays the binaries
  out at $ModuleFolder\Tools so Get-MsixToolsRoot finds them automatically.
- Initialize-MsixToolchain now installs the SDK tools first (so MakeAppx +
  signtool are present before PSF / Procmon / msixmgr touch a package).
- Get-MsixToolsRoot now walks up to four parent levels looking for a
  Tools\MakeAppx.exe sibling, scans every versioned subfolder under the
  Windows 10/11 SDK install (not just the unversioned ones), and emits a
  copy-pasteable resolution menu in the error message instead of a one-liner.
- Get-MsixToolsRoot -AutoInstall triggers Install-MsixSdkTools on miss.
- Get-MsixToolsRoot -Refresh drops the session cache.

## v0.9.0 — heuristic auto-fixers, MFR, VC runtime bundling, compare

Modelled on the feature surface of leading commercial MSIX edit
tool). Everything here is opt-in and PowerShell-native.

- MFR (Modern File Redirection) typed builder — TMurgent fork's MFRFixup.dll:
    New-MsixMfrTraditionalRule, New-MsixMfrLocalRule, New-MsixPsfMfrConfig,
    Get-MsixMfrKnownFolders. Supports ILV-aware mode + COW (default/enablePe/
    disableAll) + Traditional & Local known-folder catalogues.

- RegLegacyFixups: extended with FakeDelete, DeletionMarker, Hklm2Hkcu types
    (was previously ModifyKeyAccess only).

- VC++ runtime detection + bundling (Get-MsixVcRuntimeReferences,
    Add-MsixVcRuntimeBundle) — scans PE imports for missing msvcp140 /
    vcruntime140 / ucrtbase, locates them in a VS Redist source folder
    (architecture-aware), copies them in.

- heuristic heuristic auto-fixers (each opt-in):
    Add-MsixCapability / Get-MsixKnownCapabilities — standard + rescap.
    Get-MsixUninstallerCandidates / Remove-MsixUninstallerArtifacts —
        strip uninst*/setup* leftovers.
    Get-MsixRunKeyEntries — surface HKLM/HKCU \Run autostart entries
        baked in by the original installer.
    Get-MsixAliasCandidates — suggest AppExecutionAlias targets.
    Add-MsixSplashScreen — patch a splash image into the PSF launcher
        startScript so users see feedback while a slow first-run runs.
    Update-MsixPackageVersion — bump the 4-part Identity Version
        (Major/Minor/Build/Revision) with optional KeepLastZero.
    Get-MsixHeuristicFindings — read-only roll-up of all the above; merged
        into Get-MsixStaticAnalysis so Invoke-MsixInvestigation surfaces
        them automatically.

- Invoke-MsixAutoFix — heuristic staged orchestrator. Drives a curated
    set of fixers (RemoveUninstallers, BumpVersion, AddCapabilities,
    InjectPsf, BundleVcRuntimes, AddSplashImage) and signs ONCE at the end.
    -DryRun reports stages without mutating.

- Compare-MsixPackage — diffs two .msix files: Identity / Properties /
    Capabilities / Applications, file list (added/removed/modified by
    SHA-256 hash), and signing state. Returns a structured
    HasChanges / ManifestChanges / FileChanges / SigningChanges object.

## v0.8.0 — Trace parser, Pester tests, msixmgr auto-update, PSADT scripts

- Trace Fixup output parser (DebugView-saved logs):
    ConvertFrom-MsixTraceLine, Get-MsixTraceOutput, Get-MsixTraceFailures,
    ConvertFrom-MsixTraceToFindings — turns OutputDebugString lines back
    into structured failure objects and maps them to fixup categories.
    Get-MsixCompatibilityReport / Invoke-MsixInvestigation now accept
    -TraceLogPath so a saved DebugView trace folds straight into the
    same Findings + RecommendedCommands flow that procmon already uses.

- msixmgr auto-installer (App Attach):
    Install-MsixMgr / Update-MsixMgr / Get-MsixMgrVersion pull
    https://aka.ms/msixmgr. Initialize-MsixToolchain now installs PSF +
    Procmon + msixmgr in one call (skip individual ones with -Skip).

- Standard scripts (PSADT-flavoured templates):
    Get-MsixStandardScripts catalogue.
    New-MsixStandardScript renders a customised .ps1 from a template
        (CreateShortcut, CopyIconToAppData, CleanupOldUserData,
         RegisterFileAssociation, CustomerSettingsBootstrap).
    Set-MsixScriptSignature signs scripts with the same cert as the package.
    Add-MsixStandardScript: high-level "generate + sign + inject as PSF
        startScript" in one call.

- Pester test suite under MSIX.Tests\:
    Builders, Manifest, Validation, Trace, Limitations, Recommendations,
    AppIsolation, Scripts. Runner: MSIX.Tests\Invoke-MsixTests.ps1.
    Pure-function tests so CI does not need the toolchain installed.

## v0.7.0 — TMurgent PSF, Sandbox debug, App Attach, App Isolation

- TMurgent PSF auto-installer:
    Install-MsixPsfBinaries / Update-MsixPsfBinaries / Get-MsixPsfBinariesVersion
    Pulls latest release from TimMangan/MSIX-PackageSupportFramework, includes
    PsfLauncher / PsfRuntime / StartingScriptWrapper / MFRFixup.
- Procmon auto-installer:
    Install-MsixProcMon / Update-MsixProcMon — pulls Sysinternals zip.
- Initialize-MsixToolchain — one-call setup of both PSF and Procmon.

- Debug session helper:
    Start-MsixDebugSession — runs static analysis, prints copy-paste recommended
    commands, optionally installs the package, launches Procmon and DebugView.
    Get-MsixDebugRecommendations — emits exact PowerShell commands per finding.

- Windows Sandbox bootstrap:
    New-MsixSandboxConfig / Start-MsixSandbox — generates a .wsb file that
    boots a clean sandbox with the module + drop folder mapped, and auto-runs
    Start-MsixDebugSession on logon.

- App Attach:
    New-MsixAppAttachImage — produces a VHDX (Hyper-V module) or CIM (msixmgr)
    from one or more .msix files.
    Mount/Dismount/Test-MsixAppAttachImage — round-trip inspection.

- Win32 App Isolation (opt-in, never enabled by default):
    Add-MsixAppIsolation / Remove-MsixAppIsolation / Get-MsixIsolationCapabilities
    Adds rescap isolatedWin32-* capabilities; bumps MaxVersionTested to 26100.

- Limitations knowledge base:
    Get-MsixLimitations / Test-MsixAgainstLimitations — lists current MS-documented
    limitations and matches them against a specific package.

- Pipeline overhaul:
    Invoke-MsixPipeline now signs ONCE at the very end (no per-stage resign).
    Added -OutputPath for non-destructive runs (output to a separate file).
    Added Config.AppIsolation block.

- Add-MsixPsfV2: -OutputPath dry-run + -SkipSigning for chained mutations.

- Get-MsixCompatibilityReport now returns RecommendedCommands: a string array
  of copy-paste-ready PowerShell that addresses each finding.

- docs/ folder with per-fixup reference and limitations doc.

## v0.6.0 — Investigation + AppData + Accelerators
(see CHANGELOG section)
