# MSIX Module — Manual Test Plan

This document describes the manual / integration test scenarios that complement
the Pester suite. The Pester tests cover pure functions, parameter validation,
idempotency, edge cases, XML security, secret non-leakage, and WhatIf semantics.
The scenarios below cover behaviour that requires real packages, real signing,
real OS extension activation, and other host-dependent state.

**Use these in a controlled lab environment.** Do not run signing tests against
production secrets. Use a self-signed cert (`New-MsixSelfSignedCertificate`)
unless explicitly testing a production signing backend.

---

## Conventions

- All examples assume `Import-Module C:\temp\msix\MSIX\MSIX.psd1`.
- Test packages live in `C:\lab\` for this document. Adjust paths.
- Each scenario lists **Setup → Steps → Expected → Cleanup**.
- Where a scenario writes to disk, use `-OutputPath` to keep an audit trail.

---

## Scenario 1 — Legacy IContextMenu shell extension (com + desktop4/desktop5)

Verifies `Add-MsixLegacyContextMenu` produces a manifest that activates a
classic shell extension on Windows 10 1809+ / Windows 11.

### Setup

- Windows 10 1809 (build 17763) or later, with Developer Mode enabled.
- A test MSIX package containing a Win32 app and an in-package shell-extension
  DLL (any DLL exporting `DllGetClassObject` for a registered CLSID).
  Reference DLL: `VFS\ProgramFilesX64\Lab\ShellExt.dll`.
- A signed cert in the current user's `Cert:\CurrentUser\My` store (or a PFX
  on disk) whose `Subject` matches the package's `Identity.Publisher`.

### Steps

```powershell
$pw = Read-Host -AsSecureString 'Cert password'
Add-MsixLegacyContextMenu `
    -PackagePath 'C:\lab\TestApp.msix' `
    -ShellExtDll 'VFS\ProgramFilesX64\Lab\ShellExt.dll' `
    -Clsid       '12345678-1234-1234-1234-1234567890ab' `
    -DisplayName 'Lab Context Menu' `
    -FileTypes   '*','.log','Directory' `
    -Pfx 'C:\lab\lab.pfx' -PfxPassword $pw `
    -OutputPath  'C:\lab\TestApp-ctxmenu.msix'
```

Install: `Add-AppxPackage -Path 'C:\lab\TestApp-ctxmenu.msix'`.

Right-click any `.log` file, any directory, and the desktop. The "Lab Context
Menu" entry should appear in each case.

### Expected

- Resulting `.msix` is signed.
- `AppxManifest.xml` contains:
  - `xmlns:com`, `xmlns:desktop4`, `xmlns:desktop5`, all listed in
    `IgnorableNamespaces`.
  - `<Package><Dependencies><TargetDeviceFamily MaxVersionTested="10.0.17763.0"`
    or higher.
  - One `<com:Extension Category="windows.comServer">` under the Application's
    Extensions block with the `com:SurrogateServer` / `com:Class` registration.
  - One `<desktop4:Extension Category="windows.fileExplorerContextMenus">`
    containing `<desktop4:FileExplorerContextMenus>` with three
    `<desktop5:ItemType>` children (`Type="*"`, `Type=".log"`,
    `Type="Directory"`), each holding a
    `<desktop5:Verb Id="ContextMenuHandlers" Clsid="…"/>` — the CLSID is the
    bare lowercase GUID (no curly braces) in both `com:Class@Id` and
    `desktop5:Verb@Clsid`.
- The right-click context menu fires (on Windows 11 it may sit behind
  "Show more options" depending on the handler type).

### Cleanup

```powershell
Remove-AppxPackage 'TestApp_1.0.0.0_x64__<pfn>'
```

### Common failure modes

- Menu doesn't appear → check `MaxVersionTested` ≥ 17763 — the desktop4
  `windows.fileExplorerContextMenus` category won't activate below that.
  Also confirm `Folder`-class targets were mapped to `Directory` (the
  desktop5 schema does not accept `Folder`).
- Menu appears but click does nothing → CLSID format wrong. Both `com:Class@Id`
  and `desktop5:Verb@Clsid` must be the bare lowercase GUID, no `{}`.
- Package fails to install → missing `runFullTrust` capability.
  `Add-MsixComServerExtension` auto-injects it; if you used the lower-level
  helpers, add it manually.
- Note: an earlier module version emitted `desktop9`
  (`windows.fileExplorerClassicContextMenuHandler`); that schema turned out
  not to activate for COM-based shell extensions and was replaced by the
  com + desktop4/desktop5 pattern above.

---

## Scenario 2 — Modern IExplorerCommand context menu (desktop4)

Verifies `Add-MsixFileExplorerContextMenu` produces a working modern
context-menu handler.

### Setup

- Windows 10 1803 (build 17134) or later.
- A test MSIX with an `IExplorerCommand`-based COM server.
- Signing cert as above.

### Steps

```powershell
Add-MsixFileExplorerContextMenu `
    -PackagePath 'C:\lab\TestApp.msix' `
    -AppId       'App' `
    -VerbId      'lab-open' `
    -VerbClsid   '11111111-2222-3333-4444-555555555555' `
    -FileTypes   '.log','.txt' `
    -OutputPath  'C:\lab\TestApp-modern.msix'
```

### Expected

- Manifest gains `xmlns:desktop4` and `<desktop4:FileExplorerContextMenus>`.
- `MaxVersionTested` bumped to at least 10.0.17134.0.
- On Windows 11, the verb appears in the modern context menu (Show More
  Options → … hidden by default behind the Win11 design).

---

## Scenario 3 — Add an alias (AppExecutionAlias)

Verifies `Add-MsixAlias` writes a valid `uap3:AppExecutionAlias`.

### Steps

```powershell
Add-MsixAlias `
    -PackagePath 'C:\lab\TestApp.msix' `
    -AppIds      'App' `
    -OutputPath  'C:\lab\TestApp-alias.msix'
```

Install. From `cmd` or `pwsh`, type the name of the app's program, such as
`testapp.exe`. The packaged executable should launch.

### Expected

- `xmlns:uap3` added to the manifest.
- `<uap3:Extension Category="windows.appExecutionAlias">` under the
  Application's Extensions, with `<uap3:AppExecutionAlias>/<desktop:ExecutionAlias Alias="lab.exe">`.
- After install, `where lab.exe` finds the alias in
  `%LOCALAPPDATA%\Microsoft\WindowsApps\`.

---

## Scenario 4 — Writing in the app's own folder (the Notepad++ plugin case)

Verifies that an app can write next to its own program after
`Set-MsixInstalledLocationVirtualization`, and cannot without it.

### Setup

- Windows 10 2004 (build 19041) or later, signed in as a user without
  administrator rights.
- A packaged app that writes next to its program (e.g. a packaged Notepad++
  with the plugin manager).

### Steps

```powershell
Set-MsixInstalledLocationVirtualization `
    -PackagePath 'C:\lab\Notepadpp.msix' `
    -OutputPath  'C:\lab\Notepadpp-writes.msix'
```

Install the original package first. Open the packaged Notepad++ and use the
plugin manager to install a plugin (e.g. NppExport): that fails. Then install
`Notepadpp-writes.msix`, do the same, and start Notepad++ again.

### Expected

- Manifest gains `<uap10:Extension Category="windows.installedLocationVirtualization">`
  under `<Package>/<Extensions>`.
- `MaxVersionTested` ≥ 10.0.19041.0.
- No capability is added.
- The plugin installs and loads. Its files are in
  `%LOCALAPPDATA%\Packages\<PFID>\LocalCache\Local\Microsoft\WritablePackageRoot\VFS\ProgramFilesX64\Notepad++\plugins\`.

`Set-MsixFileSystemWriteVirtualization` does not help here: with it, the write
still fails with error 5 (access denied). It is about AppData only.

### An app that writes to a fixed path

An app that writes to `C:\Program Files\<App>` or `C:\ProgramData\<App>` instead
of to the folder it runs from needs PSF FileRedirection. See
`docs/fixup-FileRedirection.md`. AutoFix adds the rule when a trace shows the
write that failed:

```powershell
'CreateFileW: C:\ProgramData\App\app.log -> ACCESS_DENIED' | Set-Content 'C:\lab\trace.log'
$report = Invoke-MsixInvestigation -PackagePath 'C:\lab\App.msix' -TraceLogPath 'C:\lab\trace.log'
Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath 'C:\lab\App-folder.msix'
```

That log has one call, written by hand. `docs/fixup-Trace.md` has the steps to make one
from the running app.

- The report names `C:\ProgramData\App`.
- `config.json` has a rule with the base `VFS/Common AppData/App/`.
- The installed app can write there. Its files are in
  `%LOCALAPPDATA%\Packages\<PFID>\LocalCache\Local\Microsoft\WritablePackageRoot\VFS\Common AppData\App\`.

---

## Scenario 5 — Registry write virtualization

Verifies `Set-MsixRegistryWriteVirtualization`.

### Steps

```powershell
Set-MsixRegistryWriteVirtualization `
    -PackagePath 'C:\lab\App.msix' `
    -OutputPath  'C:\lab\App-reg.msix'
```

Install the original package and let the app write to
`HKEY_CURRENT_USER\SOFTWARE\App`. The key is not visible in regedit: it is in the
private hive of the package
(`%LOCALAPPDATA%\Packages\<PFID>\SystemAppData\Helium\User.dat`).

Then install `App-reg.msix` and do the same. The key is now visible in regedit.

For one key only, on Windows 11:

```powershell
Set-MsixRegistryWriteVirtualization `
    -PackagePath  'C:\lab\App.msix' `
    -ExcludedKeys 'HKEY_CURRENT_USER\SOFTWARE\App' `
    -OutputPath   'C:\lab\App-key.msix'
```

`HKEY_CURRENT_USER\SOFTWARE\App` is visible in regedit now, and any other key that
the app writes is not. `MaxVersionTested` is at least 10.0.20348.0: Windows ignores
the list in a package for an older version, and every key is visible then.

The setting changes nothing under HKLM. A key that the package itself holds
stays read-only (error 5), and other keys need the rights they always need.

---

## Scenario 6 — Win32 App Isolation opt-in

Verifies that an app from `Add-MsixAppIsolation` really runs isolated, in both
modes, and that Windows asks the user for files in AppSilo mode.

### Setup

- Windows 11 24H2 (build 26100) or later. Windows Sandbox will do, but UAC is off
  there. The file dialog and the tray icon of an app in AppSilo mode then fail, also
  when they would work on a normal PC. So first switch UAC on inside the Sandbox:

  ```powershell
  Set-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System EnableLUA 1
  Restart-Computer   # restarts Windows in the Sandbox, and keeps what is in it
  ```

- Test MSIX of a Win32 app that can open a file, such as Notepad++, and that has
  a file type association for one of its file types.
- A file outside the user's profile, for example `C:\Data\test.txt`.

### Steps

```powershell
# AppContainer (default, GA): strict isolation, ungranted access denied.
Add-MsixAppIsolation -PackagePath 'C:\lab\App.msix' -OutputPath 'C:\lab\App-isolated.msix'

# Grant specific access:
Add-MsixAppIsolation -PackagePath 'C:\lab\App.msix' -Capabilities internetClient `
    -OutputPath 'C:\lab\App-internet.msix'

# AppSilo (preview): Windows asks the user.
Add-MsixAppIsolation -PackagePath 'C:\lab\App.msix' -Mode AppSilo `
    -OutputPath 'C:\lab\App-silo.msix'

# What the module expects of each of them:
Get-Item 'C:\lab\App-*.msix' | ForEach-Object { Test-MsixIsolation -PackagePath $_.FullName } |
    Format-List ApplicationId, Mode, WouldIsolate, Reasons, Notes

# And back:
Remove-MsixAppIsolation -PackagePath 'C:\lab\App-silo.msix' -MinVersion 10.0.17763.0 `
    -OutputPath 'C:\lab\App-back.msix'
```

Install one package at a time, start the app from the Start menu, and leave it
running for the check:

```powershell
Test-MsixIsolation -PackageFamilyName (Get-AppxPackage *App*).PackageFamilyName
```

### Expected — the running app

| | Not isolated, and after Remove | AppContainer | AppSilo |
|---|---|---|---|
| `Mode` of the process | None | AppContainer | AppSilo |
| `AppContainerSid` | empty | `S-1-15-2-…` | `S-1-15-2-…` |
| Open `C:\Data\test.txt` without a file dialog, for example from the command line | works | denied | Windows asks. Yes: works, and it does not ask again, except once more for writing. No: denied |
| The same without `isolatedWin32-promptForAccess` (`-Capabilities @()`) | | | denied |
| Pick a file in the app's own Open dialog, or double-click a file of its type in Explorer | works | denied | works, without a question |
| Save settings in AppData | works | works | works |
| Settings in HKCU | works | denied | denied, without a prompt |
| Internet | works | only with `internetClient` | only with `internetClient` |
| A program on the same PC (`localhost`) | works | denied | denied |
| Icon in the system tray | works | no icon | only with `isolatedWin32-sysTrayIcon` |
| Print through GDI, as most Win32 apps do (seen on build 26100) | works | fails | only a 32-bit app, with `isolatedWin32-print` |

The token of the process is the definitive check, not the prompt: prompts can come
from other features (e.g. ASR rules). **Process Explorer → Security** shows the
same `S-1-15-2-…` SID and **AppContainer / Low** integrity. Look at the packaged
app (`…\WindowsApps\…`), not at a same-named desktop install.

### Expected — the manifest

On each isolated `<Application>`:

- both modes: `EntryPoint="Windows.PartialTrustApplication"`;
- AppContainer: `uap10:TrustLevel="appContainer"` and
  `uap10:RuntimeBehavior="packagedClassicApp"`;
- AppSilo: `uap18:EntryPoint="Isolated.App"`, `uap18:TrustLevel="appContainer"` and
  `uap18:RuntimeBehavior="appSilo"`; and for `Windows.Desktop`
  `MaxVersionTested` at least `10.0.26226.0` and `MinVersion` at least `10.0.26100.0`.

`runFullTrust` is gone, unless something in the package needs it. The log then
says what.

### When the result is different

`Test-MsixIsolation -PackagePath` names the first four of these.

1. **`Mode` is AppContainer or None, and you expected AppSilo.** `MaxVersionTested`
   is below `10.0.26226.0`: Windows then ignores the `uap18` attributes. Packages
   from older versions of the module have this fault: isolate them again. Those from
   0.71.0 run at full trust. Later ones are in a plain AppContainer, and with
   `isolatedWin32-promptForAccess`, the default, they do not start at all.
2. **The app does not start.** Event log
   `Microsoft-Windows-AppModel-Runtime/Admin`: `0x80070057` means an
   `isolatedWin32-*` capability with an app in a plain AppContainer; `0x8007026F`
   means a program without relocation information.
3. **The internet works without `internetClient`.** The package has `runFullTrust`.
   Windows then opens the network for the isolated app too.
4. **The package does not install (`0x80073CF6`, `windows.certificates`).** It has both a
   certificate and an `isolatedWin32-*` capability.
5. **Windows denies a file without asking.** After a Yes for one file it does so for
   everything else in that folder (seen on build 26100). After a Yes for the folder
   itself, the app can read the files in it, and Windows asks per file for writing.
6. **The app cannot save any more.** Once the user has answered a prompt, picked a
   file in the file dialog or opened one with the app, renaming and replacing files
   fails (seen on build 26100), also in the app's own package data and after a new
   start. Many programs save that way.

---

## Scenario 7 — Add a Win32 firewall rule

Verifies `Add-MsixFirewallRule` lands under `Package/Extensions` (not
Application/Extensions) per the fix in issue #12.

### Steps

```powershell
Add-MsixFirewallRule `
    -PackagePath 'C:\lab\App.msix' `
    -AppId       'App' `
    -Executable  'VFS\ProgramFilesX64\App\App.exe' `
    -Direction   'in' `
    -Protocol    'TCP' `
    -LocalPort   '8443' `
    -OutputPath  'C:\lab\App-fw.msix'
```

### Expected

- `<desktop2:Extension Category="windows.firewallRules">` lives under
  `<Package><Extensions>`, NOT under `<Application><Extensions>`.
- `runFullTrust` rescap is auto-injected (firewall rules require it).
- After install, `Get-NetFirewallRule -DisplayGroup '<package-display-name>'`
  shows the rule.
- After uninstall, the rule is removed (rule lifecycle follows the package).

---

## Scenario 8 — Self-signed cert + sandbox debug flow

Verifies the end-to-end self-sign + sandbox bootstrap.

### Steps

```powershell
Start-MsixSandbox -DropFolder 'C:\lab' -PackageName 'App.msix' -AutoSign

$thumbprint = (Get-AuthenticodeSignature -LiteralPath 'C:\lab\App.msix').SignerCertificate.Thumbprint
Get-ChildItem Cert:\CurrentUser\My, Cert:\CurrentUser\CA | Where-Object Thumbprint -eq $thumbprint
```

### Expected

- A self-signed certificate is made for the package's own publisher, and the
  package is signed with it.
- The last command shows nothing: neither the certificate nor its private key
  stays in a store of this PC, and nothing here trusts it.
- A Windows Sandbox session opens, trusts the certificate and installs the
  package, with DebugView running.

---

## Scenario 9 — Trusted Signing backend (production-style)

Verifies `Invoke-MsixSigning -Signer TrustedSigning`. Requires an Azure Trusted
Signing account with a CodeSigningProfile.

### Setup

- Az.CodeSigning module installed.
- `$ToolsRoot\Tools\TrustedSigning\Azure.CodeSigning.Dlib.dll` present (or
  pass `-TrustedSigningClientDll`).
- `az login` already completed.

### Steps

```powershell
Invoke-MsixSigning -PackagePath 'C:\lab\App.msix' -Signer TrustedSigning `
    -TrustedSigningAccount  'MyAccount' `
    -TrustedSigningProfile  'MyProfile' `
    -TrustedSigningEndpoint 'https://eus.codesigning.azure.net'
```

### Expected

- No password prompt; auth flows via Azure CLI session.
- A temp JSON metadata file is created in `$env:TEMP`, used by signtool /dlib,
  then deleted in the finally block. Confirm with
  `Get-ChildItem $env:TEMP -Filter 'msix-trustedsigning-*'` after the run —
  should be empty.
- `Get-AuthenticodeSignature 'C:\lab\App.msix'` reports
  `SignerCertificate.Subject` starting with `CN=` of the Trusted Signing cert.
- No `SignTool /p` warning emitted (we're not using a PFX).

---

## Scenario 10 — Atomic packaging: signing failure leaves original intact

Verifies the C4 fix — original package never overwritten if signing fails.

### Steps

```powershell
# Use a deliberately wrong PFX password
$wrongPw = ConvertTo-SecureString 'WRONG' -AsPlainText -Force
$origHash = (Get-FileHash 'C:\lab\App.msix').Hash

try {
    Set-MsixFileSystemWriteVirtualization `
        -PackagePath 'C:\lab\App.msix' `
        -Pfx 'C:\lab\lab.pfx' -PfxPassword $wrongPw `
        -UnsignedOutputPath 'C:\lab\App-unsigned-fallback.msix'
} catch {
    Write-Host "Expected signing failure: $_"
}

$afterHash = (Get-FileHash 'C:\lab\App.msix').Hash
$origHash | Should -Be $afterHash    # unchanged
Test-Path 'C:\lab\App-unsigned-fallback.msix' | Should -BeTrue
```

### Expected

- `App.msix` is byte-identical before and after the failed signing run.
- The unsigned scratch is preserved at `App-unsigned-fallback.msix` so the
  operator can re-sign manually.

---

## Scenario 11 — WhatIf preview produces inspectable XML without mutation

Verifies the M1 fix — `-WhatIf` runs unpack/edit/pack but skips signing and
the final Move-Item.

### Steps

```powershell
$origHash = (Get-FileHash 'C:\lab\App.msix').Hash

Set-MsixFileSystemWriteVirtualization `
    -PackagePath 'C:\lab\App.msix' `
    -UnsignedOutputPath 'C:\lab\App-preview.msix' `
    -WhatIf

$afterHash = (Get-FileHash 'C:\lab\App.msix').Hash
$origHash | Should -Be $afterHash
```

### Expected

- Original package unchanged.
- `preview-manifest.xml` contains the edits we would have made.
- `App-preview.msix` contains the unsigned scratch (if the unpack-edit-pack
  ran without error).
- No signtool invocation occurs.

---

## Scenario 12 — Authenticode-verified tool download

Verifies the H1 fix — every downloaded binary's leaf signer is checked
against the trusted-publisher allowlist.

### Setup

- Fresh machine with no MSIX module toolchain yet.
- `Initialize-MsixToolchain` takes no tools-root parameter. It installs into
  the module folder: the SDK tools in `Tools\`, the other tools in `psf\`,
  `procmon\`, `debugview\`, `msixmgr\` and `runtime\` beside it. Use a module
  copy you can write to and throw away afterwards.

### Steps

```powershell
Initialize-MsixToolchain
```

### Expected

- Each tool download (PSF, Procmon, SDK tools, App Runtime, DebugView) is
  followed by `Authenticode verified:` log lines naming the leaf signer.
  msixmgr is the exception: its verification is off by default (upstream
  signing is broken, microsoft/msix-packaging#710) and a warning says so.
- `procmon\`, `debugview\` and `msixmgr\` hold the tools (`Procmon.exe`,
  `Dbgview64.exe`, `msixmgr.exe`), not only their `.installed` marker. A
  regression once left just the marker there while the install reported
  success.
- If you tamper with a downloaded binary (e.g. replace `signtool.exe` with a
  random EXE) and re-run, the verification fails with a clear error naming the
  file and the actual signer's Subject.
- From BuildTools 10.0.26100.9457 / 10.0.28000.2957 on, the `appxsip.dll` line
  names `CN=Microsoft Windows Kits Publisher, O=Microsoft Corporation, ...`.
- Remove that entry from `signers.json` and run `Install-MsixSdkTool` again:
  nothing is copied to `Tools\`, the error lists every rejected file under its
  signer, offers `Install-MsixSdkTool -Version <verified version>` plus
  `Initialize-MsixToolchain -Skip Sdk`, and links the signers.json governance.
  A following `Get-MsixToolsRoot` (on a machine with no other toolchain)
  quotes that failure before its usual remedies.
- With that entry still removed, install a release the trimmed list still
  trusts (`Install-MsixSdkTool -Version 10.0.28000.2705 -Force`) and run
  `Initialize-MsixToolchain -Skip Psf`. It completes: the SDK tools stay at
  2705, one `WARNING:` names the rejected newest release and repeats that
  error's advice, and the `Sdk` result shows `Updated = False` with
  `RejectedVersion` set. `Get-MsixToolsRoot -Refresh` resolves the kept tools.
  Restore `signers.json` afterwards.
- PSF: while the latest TMurgent release ships unsigned binaries (v2026.10.13
  and v2026.11.14 do), `Install-MsixPsfBinary` without `-Version` fails, lists
  the unsigned files, and offers `-Version v2026.07.01`. With that tag it
  installs, and `Update-MsixPsfBinary -Version v2026.07.01` is then a no-op.

---

## Scenario 13 — XXE / billion-laughs rejected

Verifies the H4 fix — manifest XML loaders refuse hostile input.

### Steps

```powershell
$xxe = @'
<?xml version="1.0"?>
<!DOCTYPE p [ <!ENTITY x SYSTEM "file:///etc/passwd"> ]>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10">
  <Identity Name="&x;" Publisher="CN=X" Version="1.0.0.0" />
</Package>
'@

{ New-MsixManifestDocument -XmlText $xxe } | Should -Throw '*DTD*'
```

### Expected

- Throws because DTD processing is prohibited. Identical for billion-laughs
  payloads.

---

## CI regression suite — what runs automatically

The `.github/workflows` Pester + PSScriptAnalyzer job covers:

- The full Pester suite under `MSIX.Tests/` (security, idempotency,
  edge cases, WhatIf, validation, helper-pattern guards, etc.) -- the
  count grows release-on-release, so the authoritative number lives
  in the test-runner output, not this document. As of v0.70.6 the
  suite was 364 / 0 / 1; the next release will report its own count
  in `CHANGELOG.md` and `msix.psd1`'s release notes.
- PSScriptAnalyzer on every `.ps1` and the `.psd1` -- must be 0
  Error + 0 Warning findings scoped to the MSIX module.
- UTF-8 BOM check on `.Tests.ps1` files (the
  `PSUseBOMForUnicodeEncodedFile` rule).
- Module-contract test asserting `msix.psd1`'s `FunctionsToExport` /
  `AliasesToExport` matches the actual runtime exports (issue #41,
  so the manifest stays the single source of truth).

Anything in this document that *can't* be expressed as a Pester test (real
package installs, real signing services, real shell-extension activation)
should be run manually before each release.

### Running the suite on hardened hosts (issue #47)

Pester emits an NUnit XML artifact by default. The exporter calls
`Get-CimInstance Win32_*` for environment metadata, which needs WMI/CIM
privileges that locked-down developer workstations and build agents may
revoke. The tests themselves don't care, but the end-step throws and
the wrapper correctly exits with the infra-failure code.

If you see `Get-CimInstance: Access denied` from
`Write-NUnitEnvironmentInformation` on your host, run the suite with
`-DisableTestResult` (alias `-NoTestResult`):

```powershell
# Hardened workstation -- skip the NUnit artifact:
pwsh .\MSIX.Tests\Invoke-MsixTests.ps1 -DisableTestResult
```

This disables `TestResult.Enabled` for that run only. CI keeps the
default and still publishes the NUnit XML for downstream consumption.

---

## Release checklist

Before tagging a release:

- [ ] Full Pester suite green on PowerShell 7
      (`pwsh MSIX.Tests/Invoke-MsixTests.ps1`). Record the actual
      pass / fail / skip counts in the release notes; the suite grows
      release-on-release so a hard-coded number here will lag.
- [ ] PSScriptAnalyzer reports zero Error + zero Warning findings when
      scoped to the MSIX module (`Invoke-ScriptAnalyzer -Path .
      -Recurse -Severity Error,Warning`).
- [ ] Scenarios 1, 4, 7, 8, 10, 11, 13 executed manually and pass.
- [ ] Scenario 9 executed against the production Trusted Signing account.
- [ ] `CHANGELOG.md` updated.
- [ ] `MSIX.psd1` `ModuleVersion` bumped per SemVer.
- [ ] PSGallery publish dry-run (`Publish-Module -WhatIf`) clean.

---

## Scenario 14 — Runtime deployment verification (Hyper-V)

Validates the real (non-mocked) `Test-MsixDeployment` path: PowerShell Direct,
cert trust, install, launch, probe, verdict, checkpoint restore.

### Setup

- A Hyper-V host with the module installed.
- A golden VM (e.g. `Win11-24H2`): Windows 11, **sideloading/Developer Mode
  enabled**, local admin account, a checkpoint named `clean` taken while idle.
- A signed test package + its `.cer` (e.g. from `Invoke-MsixSelfSign`).

### Steps

```powershell
$cred = Get-Credential   # VM local admin

$r = Test-MsixDeployment -PackagePath 'C:\lab\App.msix' -VMName 'Win11-24H2' `
        -Credential $cred -CertPath 'C:\lab\App.cer' -Checkpoint 'clean' `
        -SettleSeconds 15

$r | Format-List Passed, Reasons, PackageFullName, ProcessAlive, CrashDetected
```

Optionally layer a modification package into the same run:

```powershell
Test-MsixDeployment -PackagePath 'C:\lab\App.msix' -VMName 'Win11-24H2' `
    -Credential $cred -CertPath 'C:\lab\App.cer' -Checkpoint 'clean' `
    -ModificationPackagePaths 'C:\lab\App-settings.msix'
```

### Expected

- `Installed` = true, `PackageFullName` populated.
- `Launched` = true; `ProcessAlive` = true after the settle window; the process
  path is under `...\WindowsApps\...`.
- `CrashDetected` = false; `EventLogArtifacts` empty on a healthy run.
- `Passed` = true.
- With `-ModificationPackagePaths`: `ModificationsInstalled` matches the count
  and the layered content is visible in the container
  (`Invoke-MsixContainerCommand`).
- After the run (without `-KeepInstalled`): the package is removed and the VM
  is back at the `clean` checkpoint.

### Failure-mode checks (deliberate)

- Unsigned package → `Installed` = false, `Reasons` carries the
  `Add-AppxPackage` error (0x800B0100-class).
- Package whose exe exits immediately → `ProcessAlive` = false,
  `Passed` = false, reason "No packaged process alive".
- On any failure, feed `EventLogArtifacts` (and a ProcMon capture) into
  `Invoke-MsixAutoFixFromAnalysis` and re-run — the loop should converge.
