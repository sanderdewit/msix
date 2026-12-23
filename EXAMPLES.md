# MSIX Module — Copy-Paste Examples

End-to-end recipes for the common tasks. Every snippet is self-contained:
load the module, set inputs, run. Comments explain the *why* alongside the
*what*.

```powershell
Import-Module C:\temp\msix\MSIX\MSIX.psd1
```

---

## Table of contents

1. [Inspect a package without unpacking](#1-inspect-a-package-without-unpacking)
2. [Update the Publisher and re-sign](#2-update-the-publisher-and-re-sign)
3. [Inject a PSF FileRedirection fixup](#3-inject-a-psf-fileredirection-fixup)
4. [Add a legacy IContextMenu shell extension](#4-add-a-legacy-icontextmenu-shell-extension-com--desktop4desktop5)
5. [Add a modern IExplorerCommand context menu (desktop4)](#5-add-a-modern-iexplorercommand-context-menu-desktop4)
6. [Add an AppExecutionAlias](#6-add-an-appexecutionalias)
7. [Let an app write in its own folder](#7-let-an-app-write-in-its-own-folder)
8. [Fix Notepad++ plugins that want to write to Program Files](#8-fix-notepad-plugins-that-want-to-write-to-program-files)
9. [Add a Windows Firewall rule that lives with the package](#9-add-a-windows-firewall-rule-that-lives-with-the-package)
10. [Bundle a Visual C++ runtime](#10-bundle-a-visual-c-runtime)
11. [Static analysis + auto-fix in one pass](#11-static-analysis--auto-fix-in-one-pass)
12. [Sign with Azure Trusted Signing (production)](#12-sign-with-azure-trusted-signing-production)
13. [Sign with Azure Key Vault via AzureSignTool](#13-sign-with-azure-key-vault-via-azuresigntool)
14. [Self-signed dev cert and Windows Sandbox debug session](#14-self-signed-dev-cert-and-windows-sandbox-debug-session)
15. [Compare two packages](#15-compare-two-packages)
16. [App Attach VHDX for multi-session hosts](#16-app-attach-vhdx-for-multi-session-hosts)
17. [Full pipeline: publisher + PSF + signing in one call](#17-full-pipeline-publisher--psf--signing-in-one-call)
18. [Standard scripts (PSADT-flavoured, parameterised)](#18-standard-scripts-psadt-flavoured-parameterised)
19. [App isolation (opt-in)](#19-app-isolation-opt-in-appcontainer--appsilo)
20. [Packaged Windows services, shell handlers, toast activators](#20-packaged-windows-services-shell-handlers-toast-activators)
21. [Work with .msixbundle files](#21-work-with-msixbundle-files)
22. [Shared runtime framework packages (one Java for all apps)](#22-shared-runtime-framework-packages-one-java-for-all-apps)
23. [Modification packages: settings + golden-image deltas](#23-modification-packages-settings--golden-image-deltas)
24. [Runtime verification in a Hyper-V VM](#24-runtime-verification-in-a-hyper-v-vm)
25. [Regenerate resources.pri after brand edits](#25-regenerate-resourcespri-after-brand-edits)
26. [Distribute with a .appinstaller (auto-update)](#26-distribute-with-a-appinstaller-auto-update)

---

## 1. Inspect a package without unpacking

`Get-MsixManifest` extracts AppxManifest.xml directly from the archive — no
MakeAppx required.

```powershell
$m = Get-MsixManifest -Path 'C:\drop\App.msix'

$m.Package.Identity.Name      # 'Contoso.App'
$m.Package.Identity.Publisher # 'CN=Contoso, O=Contoso, C=NL'
$m.Package.Identity.Version   # '1.2.3.4'

# Iterate all Application elements
$doc = New-MsixManifestDocument -Document $m
Get-MsixManifestApplication -Manifest $doc -All |
    ForEach-Object { "$($_.GetAttribute('Id')) -> $($_.GetAttribute('Executable'))" }
```

---

## 2. Update the Publisher and re-sign

Use when the original signing identity is gone and you need to re-publisher
the package to match a new cert.

```powershell
$pw = Read-Host -AsSecureString 'New cert PFX password'
Update-MsixSigner `
    -PackagePath 'C:\drop\App.msix' `
    -Publisher   'CN=New Owner, O=NewCo, C=NL' `
    -Pfx 'C:\certs\newco.pfx' -PfxPassword $pw
```

It changes the package itself. A file name that holds the old publisher id gets
the new one.

The cmdlet asserts the cert Subject matches the new Publisher before signing
(prevents "publisher mismatch" install failures).

---

## 3. Inject a PSF FileRedirection fixup

Use when the app writes to a fixed path such as `C:\Program Files\<App>\`,
or when the package must also work on Windows 10 before 2004. For an app that
writes next to its own program, section 7 is simpler. PSF intercepts the Win32
file APIs and sends the writes to the user's profile.

```powershell
$logRedirect = New-MsixPsfFileRedirectionConfig `
    -Base 'VFS/ProgramFilesX64/App' -Patterns '.*\.log$'

$pw = Read-Host -AsSecureString
Add-MsixPsfV2 `
    -PackagePath 'C:\drop\App.msix' `
    -Fixups @($logRedirect) `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\App-psf.msix'
```

`-Base` is a folder in the package, and also stands for the same folder on the
disk: `VFS/ProgramFilesX64/App` for `C:\Program Files\App`,
`VFS/Common AppData/App` for `C:\ProgramData\App`. More names are in
`docs/fixup-FileRedirection.md`. For multiple fixups, build them separately and
pass an array to `-Fixups`.

When a trace or a Process Monitor capture shows that the app could not write in
such a folder, the analysis of section 11 adds this rule for you.

---

## 4. Add a legacy IContextMenu shell extension (com + desktop4/desktop5)

Classic shell extension DLLs (the kind that fail to load if Explorer can't
find the DLL via registry). MSIX hosts them in a surrogate process.

```powershell
$pw = Read-Host -AsSecureString
Add-MsixLegacyContextMenu `
    -PackagePath 'C:\drop\App.msix' `
    -ShellExtDll 'VFS\ProgramFilesX64\App\ShellExt.dll' `
    -Clsid       '12345678-1234-1234-1234-1234567890ab' `
    -DisplayName 'My Tools' `
    -FileTypes   '*','.log','Directory' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\App-ctxmenu.msix'
```

Notes:

- Works from Windows 10 1809 (build 17763) with the default schema;
  `MaxVersionTested` is auto-bumped. Pass `-Schema desktop9` (or `Both`) for
  the classic-handler registration (Win11 21H2+, classic "Show more options"
  menu).
- CLSID can be passed with or without curly braces — the cmdlet normalises.
- `-FileTypes '*'` registers the handler for all files; `.log` is type-specific;
  `Directory` matches folders; `Drive` matches drive roots.
- `runFullTrust` is auto-injected (required for COM surrogate).

---

## 5. Add a modern IExplorerCommand context menu (desktop4)

The modern, recommended pattern for new shell extensions.

```powershell
$pw = Read-Host -AsSecureString
Add-MsixFileExplorerContextMenu `
    -PackagePath 'C:\drop\App.msix' `
    -AppId       'App' `
    -VerbId      'open-with-app' `
    -VerbClsid   '11111111-2222-3333-4444-555555555555' `
    -FileTypes   '.log','.txt' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\App-modern-ctx.msix'
```

Requires Windows 10 1803 (build 17134). Auto-bumped.

---

## 6. Add an AppExecutionAlias

Lets users invoke the packaged app by short name from cmd or pwsh
(`mytool.exe` → packaged app).

```powershell
$pw = Read-Host -AsSecureString
Add-MsixAlias `
    -PackagePath 'C:\drop\App.msix' `
    -AppIds      'App' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\App-alias.msix'
```

The alias has the name of the app's program. After install, `where mytool.exe`
resolves to `%LOCALAPPDATA%\Microsoft\WindowsApps\mytool.exe`.

---

## 7. Let an app write in its own folder

Windows denies a packaged app to write next to its own program, under
`C:\Program Files\WindowsApps`. An app that keeps a log, its settings or its
plugins there needs this setting (Windows 10 2004 and later):

```powershell
$pw = Read-Host -AsSecureString

Set-MsixInstalledLocationVirtualization `
    -PackagePath 'C:\drop\App.msix' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\App-writes.msix'
```

Each user gets their own files, in
`%LOCALAPPDATA%\Packages\<family>\LocalCache\Local\Microsoft\WritablePackageRoot`.
They survive an update of the package and go away with the package.

The setting has one side effect. What the app writes in `%APPDATA%` goes to the
user's real folder instead of a private copy, so other programs see it and it
stays behind when the package is removed. Users who already had the app keep
their private files. `%LOCALAPPDATA%` stays private.

To give the users the files of the new version after an update, also where they
changed them:

```powershell
Set-MsixInstalledLocationVirtualization -ModifiedItems reset `
    -PackagePath 'C:\drop\App.msix' `
    -OutputPath  'C:\drop\App-writes.msix'
```

Which setting for which place:

| The app writes in | Use |
|---|---|
| its own folder (`C:\Program Files\WindowsApps\<package>`) | `Set-MsixInstalledLocationVirtualization`; PSF FileRedirection for Windows 10 before 2004 |
| a fixed path such as `C:\Program Files\<App>` or `C:\ProgramData\<App>` | PSF FileRedirection (section 3) |
| AppData, and other programs must see the files | `Set-MsixFileSystemWriteVirtualization` |
| HKCU, and other programs must see the keys | `Set-MsixRegistryWriteVirtualization` |
| HKLM | no manifest setting; PSF RegLegacyFixups (`docs/fixup-RegLegacy.md`) |

On Windows 11, `Set-MsixRegistryWriteVirtualization` can also do this for one key
and keep the rest of HKCU private:

```powershell
Set-MsixRegistryWriteVirtualization `
    -ExcludedKeys 'HKEY_CURRENT_USER\Software\Contoso' `
    -PackagePath 'C:\drop\App.msix' `
    -OutputPath  'C:\drop\App-key.msix'
```

Windows 10 does not know this list. There, the app writes all its keys in the real
HKCU.

---

## 8. Fix Notepad++ plugins that want to write to Program Files

The Notepad++ plugin manager puts a plugin in the `plugins` folder next to
`notepad++.exe`. In a package that is the app's own folder, where Windows denies
the write. The setting of section 7 allows it:

```powershell
$pw = Read-Host -AsSecureString

Set-MsixInstalledLocationVirtualization `
    -PackagePath 'C:\drop\Notepadpp.msix' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\Notepadpp-plugins.msix'
```

The same goes for other apps that install plugins, themes or languages next to
their program. PSF FileRedirection is not enough when the plugin is a DLL: the
app can save it, but it does not load.

---

## 9. Add a Windows Firewall rule that lives with the package

The rule is created on install and removed on uninstall — no `netsh` in your
deployment scripts.

```powershell
$pw = Read-Host -AsSecureString
Add-MsixFirewallRule `
    -PackagePath 'C:\drop\App.msix' `
    -AppId       'App' `
    -Executable  'VFS\ProgramFilesX64\App\App.exe' `
    -Direction   'in' `
    -Protocol    'TCP' `
    -LocalPort   '8443' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath  'C:\drop\App-fw.msix'
```

The rule lands under `<Package><Extensions>` (correct per the schema; fixed
in issue #12). `runFullTrust` is auto-injected.

---

## 10. Bundle a Visual C++ runtime

When an app needs `vcruntime140.dll` etc., bundle them directly so the host
doesn't need the redistributable installed.

```powershell
# Detect which VC runtimes the EXEs and DLLs import (their import tables)
$refs = Get-MsixVcRuntimeReference -PackagePath 'C:\drop\App.msix'
$refs.Missing                                          # names not in the package
$refs.MissingImports | Format-Table Name, Architecture, File
$refs.MissingDebug                                     # debug CRT: reported, never bundled

# Bundle the matching DLLs from a VS Redist source folder
$pw = Read-Host -AsSecureString
$r = Add-MsixVcRuntimeBundle `
    -PackagePath 'C:\drop\App.msix' `
    -SourceFolder 'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Redist\MSVC\<version>\x64' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath 'C:\drop\App-vcrt.msix'
$r.Copied      # Name, Architecture, Folder of every DLL copied in
$r.Warnings    # what bundling cannot fix: the debug CRT, arm64, a folder two architectures need
```

The `<version>\x64` folder holds `Microsoft.VC143.CRT` and, next to it, the
`.OpenMP` (`vcomp140.dll`), `.CXXAMP` (`vcamp140.dll`) and, when Visual Studio's
MFC component is installed, `.MFC` folders. A DLL the package imports and the
source folder lacks fails the call, so point at that folder rather than at
`Microsoft.VC143.CRT` alone, and not at `onecore\` or `debug_nonredist\`.

Each program gets DLLs of its own architecture, in its own folder: the first
executable's folder gets every DLL the package misses, and each other program
gets what its folder's files import, so helper programs start too. With each DLL
come the runtime DLLs it imports itself (x64 `msvcp140.dll` brings
`vcruntime140_1.dll`). For a package with x86 and x64 programs, point
`-SourceFolder` at a folder that holds both architectures (for example copies of
the two `<version>\<arch>` folders under `x86\` and `x64\`).

Programs built with Visual C++ 2010, 2012 or 2013 import `msvcr100.dll` /
`msvcp100.dll`, `msvcr110.dll` / `msvcp110.dll` or `msvcr120.dll` / `msvcp120.dll`.
No Visual Studio Redist folder holds those, so put them in the same `x86\` and
`x64\` folders, taken from Microsoft's VC++ 2010, 2012 or 2013 redistributable.
The VC++ 2010 SP1 redistributable keeps its current files (10.0.40219.325) in its
patch, `msp_kb2565063.msp`; `vc_red.cab` holds the older 10.0.40219.1 build.

---

## 11. Static analysis + auto-fix in one pass

`Invoke-MsixInvestigation` runs the static manifest scanner, the heuristic
finder, and (optionally) procmon capture and DebugView trace parsing.
`Invoke-MsixAutoFixFromAnalysis` then applies the right fixers — signing
ONCE at the end.

```powershell
$report = Invoke-MsixInvestigation -PackagePath 'C:\drop\App.msix'

# Look at what was found
$report.Findings | Format-Table Severity, Category, Symptom
$report.SuggestedFixups | Format-Table

# Apply the recommended fixes (DryRun first)
Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun

# Real run
$pw = Read-Host -AsSecureString
Invoke-MsixAutoFixFromAnalysis -Report $report `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath 'C:\drop\App-autofixed.msix'
```

With `-TraceLogPath`, the report also has what the app could not do while it ran.
`docs/fixup-Trace.md` has the steps to make that log.

`-PreferManifestOverPsf` (default `$true`) skips PSF injection when a
manifest-only fix covers the same symptom. Pass `$false` when the package must
also work on Windows 10 before 2004: the app then writes in its own folder
through PSF FileRedirection.

`Invoke-MsixAutoFixFromAnalysis` also picks up `AppExecutionAlias` findings
(emitted by `Get-MsixAliasCandidate` for top-level user-facing executables
that lack an alias) and runs `Add-MsixAlias` for the affected AppIds in
the same one-shot pass.

To trigger the alias step explicitly from the parameterised orchestrator:

```powershell
# Add aliases for every eligible top-level exe (auto-selected via
# Get-MsixAliasCandidate; skips apps that already have an alias).
Invoke-MsixAutoFix -PackagePath 'C:\drop\App.msix' `
    -AddAliases `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword (Read-Host -AsSecureString)

# Or target specific AppIds (implies -AddAliases):
Invoke-MsixAutoFix -PackagePath 'C:\drop\App.msix' `
    -AliasAppIds 'App','Worker' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw
```

To let someone else review the fixes first, write them to a file. It holds the
commands with their arguments, and which package they are for:

```powershell
$auto = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun
$plan = New-MsixRemediationPlan -PackagePath 'C:\drop\App.msix' `
    -Findings $report.Findings -AppliedFixes $auto.Plan
Export-MsixRemediationPlan -Plan $plan -Path 'C:\drop\App.plan.yaml'

# After the review: gives the same package as AutoFix
$plan = Import-MsixRemediationPlan -Path 'C:\drop\App.plan.yaml'
Invoke-MsixRemediationPlan -Plan $plan -PackagePath 'C:\drop\App.msix' `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath 'C:\drop\App-autofixed.msix'
```

`Invoke-MsixAutoFixLoop` repeats the analysis and the fixes until there is
nothing left to do. On a test PC it can also run the app after every pass, and
stop when a Process Monitor trace shows no new failures. Start PowerShell as
administrator for that, on a PC that trusts the certificate and does not have
the app:

```powershell
Invoke-MsixAutoFixLoop -PackagePath 'C:\drop\App.msix' `
    -StopOn NoNewFixes,NoRegressions -CaptureTrace `
    -Pfx 'C:\certs\cert.pfx' -PfxPassword $pw `
    -OutputPath 'C:\drop\App-autofixed.msix'
```

---

## 12. Sign with Azure Trusted Signing (production)

The recommended production signing backend. No local PFX, no password on
the command line, no key material on disk.

```powershell
# Prereq: az login; Azure.CodeSigning.Dlib.dll on disk
Invoke-MsixSigning `
    -PackagePath 'C:\drop\App.msix' `
    -Signer TrustedSigning `
    -TrustedSigningAccount  'MyProdAccount' `
    -TrustedSigningProfile  'MyProdProfile' `
    -TrustedSigningEndpoint 'https://eus.codesigning.azure.net'
```

The cmdlet writes a temp metadata JSON for signtool /dlib, then deletes it
in a finally block. Auth flows via the Azure CLI session.

---

## 13. Sign with Azure Key Vault via AzureSignTool

For HSM-backed certs in an Azure Key Vault.

```powershell
Invoke-MsixSigning `
    -PackagePath 'C:\drop\App.msix' `
    -Signer AzureSignTool `
    -KeyVaultUrl 'https://prod-vault.vault.azure.net' `
    -KeyVaultCertificate 'msix-prod-cert'
```

The module takes no client secret. AzureSignTool signs in itself: with a managed
identity, your `az login`, or the `AZURE_TENANT_ID`, `AZURE_CLIENT_ID` and
`AZURE_CLIENT_SECRET` variables that a build agent sets.

---

## 14. Self-signed dev cert and Windows Sandbox debug session

For dev / sandbox workflows where you need a quick signed package without
involving real signing infrastructure.

```powershell
# A certificate for the package's own publisher, as a .pfx and a .cer file
$cert = New-MsixSelfSignedCertificate -PackagePath 'C:\drop\App.msix' -OutputFolder 'C:\lab\cert'
Invoke-MsixSigning -PackagePath 'C:\drop\App.msix' -Pfx $cert.PfxPath -PfxPassword $cert.PfxPassword

# Start Windows Sandbox: it trusts the certificate and installs the package
Start-MsixSandbox -DropFolder 'C:\drop' -PackageName 'App.msix' -CertPath $cert.CertPath
```

`Start-MsixSandbox -AutoSign` does all three. Nothing of the certificate stays in your
certificate stores, unless you add `-KeepInStore`.

---

## 15. Compare two packages

Diff manifest + file list + signing state between two `.msix` files. Useful
in CI gates ("does this build change anything in the manifest?").

```powershell
$diff = Compare-MsixPackage `
    -LeftPath  'C:\drop\App-v1.msix' `
    -RightPath 'C:\drop\App-v2.msix'

$diff.HasChanges
$diff.ManifestChanges | Format-Table
$diff.FileChanges     | Format-Table Status, Path, LeftSize, RightSize
$diff.SigningChanges  | Format-Table
```

File-level diffs are SHA-256 based.

---

## 16. App Attach VHDX for multi-session hosts

Generate an Azure Virtual Desktop App Attach image.

```powershell
# Requires admin + Hyper-V
New-MsixAppAttachImage `
    -PackagePath 'C:\drop\App.msix' `
    -OutputPath  'C:\appattach\App.vhdx'
```

CIM format is also supported (`-FileType cim`). Mount/dismount with
`Mount-MsixAppAttachImage` / `Dismount-MsixAppAttachImage`.

---

## 17. Full pipeline: publisher + PSF + signing in one call

The full unpack → modify → repack → sign-once pipeline.

```powershell
$pw = Read-Host -AsSecureString

$fixup = New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log'

Invoke-MsixPipeline -PackagePath 'C:\drop\App.msix' `
    -OutputPath 'C:\drop\App-final.msix' `
    -Config @{
        Publisher = 'CN=Contoso, O=Contoso, C=NL'
        PSF       = @{ Fixups = @($fixup) }
        Signing   = @{
            Pfx                = 'C:\certs\cert.pfx'
            PfxPassword        = $pw
            UnsignedOutputPath = 'C:\drop\App-unsigned-fallback.msix'
        }
    }
```

- Unpacks once.
- Applies every edit to the same workspace.
- Signs exactly once at the end.
- Atomic: if signing fails, the original `App.msix` is untouched and the
  unsigned scratch is preserved at `UnsignedOutputPath`.
- `-WhatIf` runs the unpack-edit-pack stages so you can preview the result
  (via `-UnsignedOutputPath` and `-SaveManifestTo`) but skips the destructive
  sign + replace.

---

## 18. Standard scripts (PSADT-flavoured, parameterised)

Generate signed PowerShell scripts from bundled templates and inject them as PSF
`startScript` entries in one call. Customer-specific values are baked in at
generation time, so the same package base can carry per-customer state without
repackaging the binaries.

```powershell
$pw = Read-Host -AsSecureString -Prompt 'PFX password'

# Inspect the catalogue — five templates ship with the module
Get-MsixStandardScript | Format-Table Name, Description, RequiredParams

# 1) Generate + sign a script in isolation (no package touched yet)
New-MsixStandardScript -Name CreateShortcut `
    -Parameters @{
        DisplayName = 'Contoso Expenses'
        Target      = 'contosoexpenses.exe'
        Location    = 'Desktop'        # optional; default is Desktop
    } `
    -OutputPath 'C:\src\createshortcut.ps1' `
    -Pfx cert.pfx -PfxPassword $pw

# 2) Generate + sign + inject into the MSIX in one step
#    The script is added as a PSF startScript: it runs once on first launch,
#    before the main executable starts.
Add-MsixStandardScript -PackagePath app.msix -AppId 'App' `
    -Name CreateShortcut `
    -Parameters @{ DisplayName = 'Contoso Expenses'; Target = 'contosoexpenses.exe' } `
    -RunOnce -WaitForScriptToFinish -ExecutionPolicy RemoteSigned `
    -Pfx cert.pfx -PfxPassword $pw

# 3) Sign an arbitrary .ps1 you wrote yourself (same cert as the package)
Set-MsixScriptSignature -ScriptPath my-bootstrap.ps1 `
    -Pfx cert.pfx -PfxPassword $pw

# 4) Cleanup script — bake the legacy AppData path as a parameter
New-MsixStandardScript -Name CleanupOldUserData `
    -Parameters @{
        Paths            = '%AppData%\Contoso\v1;%AppData%\Contoso\v2'
        OnlyOlderThanDays = '90'
    } `
    -OutputPath 'C:\src\cleanup.ps1' `
    -Pfx cert.pfx -PfxPassword $pw
```

Bundled templates (`Get-MsixStandardScript | Select-Object Name, Description`):

| Template | What it does |
|---|---|
| `CreateShortcut` | Desktop / Start-menu `.lnk` pointing at the AppExecutionAlias. |
| `CopyIconToAppData` | Copies bundled icons to `%APPDATA%` so `.lnk` files survive updates. |
| `CleanupOldUserData` | Idempotent removal of legacy profile paths and registry keys. |
| `RegisterFileAssociation` | Per-user FTA registration for one or more file extensions. |
| `CustomerSettingsBootstrap` | Writes per-customer JSON settings to HKCU on first run. |

> **Tip:** inject the script via `Add-MsixStandardScript` and then chain
> `Invoke-MsixPipeline` with `Signing.Skip = $true` to produce an unsigned
> package for review before the final sign-off.

> **Execution policy:** Windows clients allow no scripts by default. Without
> `-ExecutionPolicy` the script then does not run, and the app starts without it.
> `RemoteSigned` gives the scripts of this app a policy of their own. A policy that
> an administrator set with Group Policy comes first.

---

## 19. App isolation (opt-in): AppContainer + AppSilo

`Add-MsixAppIsolation` makes a packaged Win32 app run in an **AppContainer**:
Windows denies it the user's files, other folders on the drive, HKCU and the
network. A capability of the package can open some of that, but not HKCU, and not a
connection to the PC itself (`localhost`). The app's own package data (AppData)
always works. Two modes:

- **AppContainer** (default, GA — Win10 2004+): a plain AppContainer. Ungranted
  access is **denied**. No capability opens the user's files, not even a document
  that the user opens with the app.
- **AppSilo** (`-Mode AppSilo`, preview — Win11 24H2): the Win32 App Isolation
  silo. A file that the user picks in the file dialog of the app, or opens with the
  app in Explorer, works. For other files Windows **asks the user**, with
  `isolatedWin32-promptForAccess`. The package installs on `10.0.26100.0` and later
  only. Read the limits for files in the help of the cmdlet first.

**Validate first** — many legacy apps break under isolation because they rely on
broad filesystem / registry access.  Use Microsoft's
[Application Capability Profiler](https://github.com/microsoft/win32-app-isolation/releases)
to discover exactly which capabilities your app needs before adding them.

```powershell
$pw = Read-Host -AsSecureString -Prompt 'PFX password'

# GA AppContainer (strict): ungranted access denied, no capabilities granted
Add-MsixAppIsolation -PackagePath app.msix -Pfx cert.pfx -PfxPassword $pw

# AppContainer that may use the internet and the home or work network
Add-MsixAppIsolation -PackagePath app.msix `
    -Capabilities internetClient, privateNetworkClientServer `
    -Pfx cert.pfx -PfxPassword $pw

# AppSilo (preview): Windows asks the user for files, and the internet works
# (see all capabilities that help: Get-MsixIsolationCapability)
Add-MsixAppIsolation -PackagePath app.msix -Mode AppSilo `
    -Capabilities isolatedWin32-promptForAccess, internetClient `
    -Pfx cert.pfx -PfxPassword $pw

# What will the app get? Then, once it runs: what did it get?
Test-MsixIsolation -PackagePath app.msix | Format-List Mode, WouldIsolate, Reasons, Notes
Test-MsixIsolation -PackageFamilyName 'MyApp_abc123def' | Format-List Mode, AppContainerSid, IntegrityLevel

# Remove isolation entirely (restores FullTrustApplication + runFullTrust).
# -MinVersion sets back what -Mode AppSilo raised.
Remove-MsixAppIsolation -PackagePath app.msix -MinVersion 10.0.17763.0 -Pfx cert.pfx -PfxPassword $pw

# Preview what the manifest would look like — no package written
Add-MsixAppIsolation -PackagePath app.msix -Mode AppSilo -Pfx cert.pfx -PfxPassword $pw -WhatIf
```

The capabilities that help (`Get-MsixIsolationCapability`). `isolatedWin32-*` is
for AppSilo; an app in a plain AppContainer does not start with it, so
AppContainer mode leaves it out with a warning:

| Capability | Mode | Grants |
|---|---|---|
| `internetClient` | both | Outbound connections |
| `internetClientServer` | both | The same, plus inbound connections |
| `privateNetworkClientServer` | both | The home or work network, in and out |
| `microphone`, `webcam` | both | The device |
| `isolatedWin32-promptForAccess` | AppSilo | Windows asks the user when the app opens a file, and remembers the answer |
| `isolatedWin32-accessToPublisherDirectory` | AppSilo | Read and write, without a prompt, in folders whose name ends with the publisher ID, such as `C:\ProgramData\Contoso_8wekyb3d8bbwe` |
| `isolatedWin32-volumeRootMinimal` | AppSilo | List `C:\` |
| `isolatedWin32-profilesRootMinimal` | AppSilo | List `C:\Users` |
| `isolatedWin32-userProfileMinimal` | AppSilo | Pass through the user's profile folder, without listing it |
| `isolatedWin32-dotNetBreadcrumbStore` | AppSilo | Write to the .NET breadcrumb store |
| `isolatedWin32-sysTrayIcon` | AppSilo | An icon and notifications in the system tray |
| `isolatedWin32-shellExtensionContextMenu` | AppSilo | COM-based entries in the Explorer context menu. On build 26100 the menu also works without it |
| `isolatedWin32-print` | AppSilo | Printing through GDI, as most Win32 apps do. On build 26100 it only helps a 32-bit app |

Windows knows no other `isolatedWin32-*` names. The package installs with one, but
the app gets nothing. HKCU and HKLM writes are never possible.

An app in a **plain AppContainer** cannot have a COM server (one on package level may
stay), Explorer context menu, toast activation, full trust process, shortcut,
AutoPlay, share target or app extension: the cmdlet stops and names what is in the
way. `-RemoveComServer` strips the COM server with its menu and toast activation, or
use `-Mode AppSilo`, where the app keeps everything (with MakeAppx from Windows SDK
10.0.26100 or later). A program without relocation information cannot be isolated in
either mode. A **PSF** package can. Only its file
redirection does not work: that fixup does not load in an AppContainer. For an app
that writes in its own folder, use `Set-MsixInstalledLocationVirtualization`.

Windows does not install a package that has a **certificate** in it
(`Add-MsixPackageCertificate`) and an `isolatedWin32-*` capability, so AppSilo mode
refuses that too. With `-Capabilities @()` the app gets its silo, but Windows does not
ask the user for files.

> The pipeline supports isolation natively — add
> `AppIsolation = @{ Mode = 'AppContainer'|'AppSilo'; Capabilities = @(...) }`
> to your `Invoke-MsixPipeline` config alongside `PSF` and `Signing`; it gives the
> same package in one unpack/repack/sign pass. AutoFix has
> `-AddAppIsolation -IsolationMode … -IsolationCapabilities …`: it isolates the app
> after its other fixes, and the log names the fixes that it leaves out because they
> do not work in an isolated app. An app that uses the network, according to the
> report, also gets `internetClient`.

---

## 20. Packaged Windows services, shell handlers, toast activators

The manifest features the capture's installer used to configure imperatively.

```powershell
$pw = Read-Host -AsSecureString

# Windows service that installs/starts with the package (agents, licensing)
Add-MsixService -PackagePath app.msix `
    -Executable 'VFS\ProgramFilesX64\App\agent.exe' -Name 'ContosoAgent' `
    -StartupType auto -StartAccount localService `
    -Pfx cert.pfx -PfxPassword $pw

# Preview / thumbnail / property shell handlers (registry-free COM + FTA)
Add-MsixShellHandlerExtension -PackagePath app.msix -Kind Preview `
    -Clsid '{D7E6F1A2-3B4C-4D5E-9F00-112233445566}' `
    -Dll 'VFS\ProgramFilesX64\App\PreviewHandler.dll' -FileTypes '.contoso' -SkipSigning

# Every handler the scanner found, in ONE unpack/repack (each call repacks the
# whole package, so one call per file type is slow on a big package)
$handlers = @(Get-MsixShellHandlerEntry -PackagePath app.msix | Where-Object CanAutoFix)
Add-MsixShellHandlerExtension -PackagePath app.msix -Handlers $handlers -SkipSigning

# Toast clicks re-activate the app
Add-MsixToastActivator -PackagePath app.msix `
    -Clsid '{ff1a2b3c-4d5e-6f70-8899-aabbccddeeff}' `
    -Executable 'VFS\ProgramFilesX64\App\app.exe' -Arguments '-ToastActivated' -SkipSigning

# Framework dependency instead of bundling DLLs (well-known MS publishers auto-filled)
Add-MsixPackageDependency -PackagePath app.msix `
    -Name Microsoft.VCLibs.140.00.UWPDesktop -MinVersion 14.0.33321.0 -SkipSigning

# Ship + install a certificate with the package (replaces the certutil step)
Add-MsixPackageCertificate -PackagePath app.msix `
    -CertificatePath .\internal-ca.cer -StoreName CA -SkipSigning
```

The scanners feed all of these into `Invoke-MsixInvestigation` findings, and
`Invoke-MsixAutoFixFromAnalysis` plans them automatically (certificates are
opt-in via `-DeclarePackageCertificates` — installing a cert is a trust
decision).

---

## 21. Work with .msixbundle files

Every mutator works on bundles through `Invoke-MsixBundleOperation` — no
per-cmdlet bundle support needed.

```powershell
$pw = Read-Host -AsSecureString

# What's inside?
Get-MsixBundleInfo -BundlePath app.msixbundle | Format-Table

# Apply any mutator to every inner package (unbundle -> mutate -> rebundle -> sign)
Invoke-MsixBundleOperation -BundlePath app.msixbundle -Operation {
    param($pkg)
    Add-MsixCapability -PackagePath $pkg -Names runFullTrust -SkipSigning
} -Pfx cert.pfx -PfxPassword $pw

# Only the x64 package; arm64/resource packages pass through untouched
Invoke-MsixBundleOperation -BundlePath app.msixbundle -Architecture x64 -Operation {
    param($pkg)
    Add-MsixAppIsolation -PackagePath $pkg -SkipSigning
} -SkipSigning

# Build a bundle from per-arch packages
New-MsixBundle -PackagePaths .\app-x64.msix, .\app-arm64.msix `
    -OutputPath .\app.msixbundle -Pfx cert.pfx -PfxPassword $pw
```

---

## 22. Shared runtime framework packages (one Java for all apps)

Stop bundling a JRE into every app: package the runtime once, patch it once.

```powershell
$pw = Read-Host -AsSecureString

# 1. Package the runtime ONCE as a framework package
New-MsixFrameworkPackage -RuntimeFolder C:\runtimes\jre-17 `
    -Name 'Contoso.Java.17' -Version 17.0.11.0 `
    -Publisher 'CN=Contoso Ltd' -Pfx cert.pfx -PfxPassword $pw

# 2. Wire each app to it: dependency + JAVA_HOME (via PSF EnvVarFixup)
Add-MsixRuntimeDependency -PackagePath app.msix `
    -FrameworkName 'Contoso.Java.17' -FrameworkMinVersion 17.0.11.0 `
    -FrameworkPublisher 'CN=Contoso Ltd' -Runtime Java `
    -Pfx cert.pfx -PfxPassword $pw

# DLL-based runtimes need no env wiring at all — the package graph is on the
# packaged process's DLL search path:
Add-MsixRuntimeDependency -PackagePath app.msix `
    -FrameworkName 'Contoso.SharedLibs' -FrameworkMinVersion 1.0.0.0 `
    -FrameworkPublisher 'CN=Contoso Ltd' -SkipSigning

# Find apps that still haul their own runtime
Get-MsixBundledRuntime -PackagePath app.msix
# ...and let autofix strip + rewire them (explicit identity required). Not for
# Python: an app starts its private Python by path.
$report = Invoke-MsixInvestigation -PackagePath app.msix
Invoke-MsixAutoFixFromAnalysis -Report $report `
    -DeduplicateBundledRuntime `
    -RuntimeFrameworkName 'Contoso.Java.17' `
    -RuntimeFrameworkMinVersion 17.0.11.0 `
    -RuntimeFrameworkPublisher 'CN=Contoso Ltd' `
    -Pfx cert.pfx -PfxPassword $pw
```

Note: env wiring pins the framework install path to the exact MinVersion —
re-run `Add-MsixRuntimeDependency` after servicing the framework.

---

## 23. Modification packages: settings + golden-image deltas

Customize a vendor MSIX without touching it — files AND registry settings.

```powershell
$pw = Read-Host -AsSecureString

# Settings + license files layered onto the vendor app
New-MsixModificationPackage -MainPackagePath vendor.msix `
    -ContentPath .\customization `
    -RegistryContent @{
        'HKLM\SOFTWARE\Vendor\App' = @{ LicenseServer = 'lic01.contoso.com'; Port = 27000 }
        'HKCU\Software\Vendor\App' = @{ Theme = 'dark' }
    } `
    -Pfx cert.pfx -PfxPassword $pw

# Or productize an existing customization: diff vendor vs customized copy
ConvertTo-MsixModificationPackage `
    -MainPackagePath vendor.msix `
    -CustomizedPackagePath vendor-customized.msix `
    -OutputPath vendor-settings.msix `
    -Pfx cert.pfx -PfxPassword $pw
```

Install order on the endpoint: main package first, then the modification
package — Windows layers them into one container view.

---

## 24. Runtime verification in a Hyper-V VM

Static analysis says a package *should* work; this proves it *does*.
Needs a golden VM (sideloading enabled) and PowerShell Direct — no VM network.

```powershell
$cred = Get-Credential   # VM local admin

$result = Test-MsixDeployment -PackagePath app.msix -VMName 'Win11-24H2' `
    -Credential $cred -CertPath app.cer -Checkpoint 'clean' `
    -ModificationPackagePaths .\vendor-settings.msix

$result.Passed          # bottom line
$result.Reasons         # why it failed, if it did
$result.EventLogArtifacts  # WER / AppXDeployment errors -> feed the autofix loop
```

The verdict object is shaped like the other `Test-Msix*` results; on failure
the artifacts flow into `Invoke-MsixAutoFixFromAnalysis` so the loop closes:
test → analyze → autofix → retest.

---

## 25. Regenerate resources.pri after brand edits

On `ms-resource:`-localized packages, editing the manifest alone changes
nothing at runtime — the displayed strings come from `resources.pri`.

```powershell
$pw = Read-Host -AsSecureString

# One call: replace the ms-resource reference AND rebuild the PRI
Set-MsixBrandMetadata -PackagePath app.msix `
    -DisplayName 'Contoso Expenses (Managed)' `
    -RegeneratePri -Pfx cert.pfx -PfxPassword $pw

# Or regenerate standalone (after any resource-affecting edits)
Update-MsixResourcePri -PackagePath app.msix -Pfx cert.pfx -PfxPassword $pw
```

---

## 26. Distribute with a .appinstaller (auto-update)

Native sideload distribution with an update policy — no MDM required
(and if you use Intune, upload the .msix directly; it's a native app type).

```powershell
New-MsixAppInstallerFile -PackagePath .\app.msix `
    -PackageUri 'https://dist.contoso.com/app.msix' `
    -OnLaunch -ShowPrompt -HoursBetweenUpdateChecks 12

# Users install by opening the .appinstaller (or:)
# Add-AppxPackage -AppInstallerFile https://dist.contoso.com/app.appinstaller
```

---

## Common gotchas

- **CLSID format**: the MSIX manifest schema wants bare GUIDs
  (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`) — no curly braces. The module
  normalises whatever you pass.
- **`MaxVersionTested`**: every manifest mutator auto-bumps this to the
  feature's minimum OS. Don't set it manually unless you know what you're
  doing.
- **`runFullTrust`**: required for COM servers, firewall rules, and most
  desktop integrations. The module auto-injects it where required (issues
  #12 and the M9 fix in PR 2).
- **Signing secrets**: prefer `-Signer TrustedSigning` over `-Signer SignTool
  -Pfx`. SignTool with a PFX exposes the password on the process command
  line (a Write-Warning fires when this happens so it shows up in CI logs).
- **WhatIf**: `-WhatIf` runs the unpack-edit-pack stages so you can preview
  the result, but skips signing and the final Move-Item to the target. Use
  `-SaveManifestTo` to capture the would-be manifest, and
  `-UnsignedOutputPath` to capture the would-be package.
