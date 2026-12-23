# Working Directory + Arguments + Start Scripts

These three "fixups" aren't separate DLLs — they're per-application options
in the PSF `config.json` that `PsfLauncher` honours when starting the target.

**References:**
- [Working Directory](https://learn.microsoft.com/windows/msix/psf/psf-current-working-directory)
- [Launching apps with parameters](https://learn.microsoft.com/windows/msix/psf/psf-launch-apps-with-parameters)
- [Run scripts to create a shortcut](https://learn.microsoft.com/windows/msix/psf/create-shortcut-with-script-package-support-framework)

## Working directory

Without PSF, packaged apps launch with `CWD = C:\Windows\System32`. Apps that
load companion files via relative paths break.

```powershell
Add-MsixPsfV2 -PackagePath app.msix `
    -Fixups @() `
    -WorkingDirectory 'VFS/ProgramFilesX64/Contoso/' `
    -Pfx cert.pfx -PfxPassword 'P@ss'
```

The `-WorkingDirectory` is applied to every Application in the package. For
per-app working directories, use `New-MsixPsfArguments` instead (next section).

## Arguments + per-app workingDirectory

```powershell
$opts = @(
    New-MsixPsfArguments -AppId 'App'      -Arguments '/silent' -WorkingDirectory 'VFS/ProgramFilesX64/App/'
    New-MsixPsfArguments -AppId 'AppAdmin' -Arguments '/admin'  -WorkingDirectory 'VFS/ProgramFilesX64/App/'
)
Add-MsixPsfV2 -PackagePath app.msix -Fixups @() -AppOptions $opts `
    -Pfx cert.pfx -PfxPassword 'P@ss'
```

Generated `applications[]`:

```json
{ "id": "App",      "executable": "VFS/.../App.exe", "arguments": "/silent", "workingDirectory": "VFS/ProgramFilesX64/App/" }
{ "id": "AppAdmin", "executable": "VFS/.../App.exe", "arguments": "/admin",  "workingDirectory": "VFS/ProgramFilesX64/App/" }
```

## Start / End scripts

`PsfLauncher` can run a PowerShell script before (or after) the target. Use it
for:

- Creating Start menu / desktop shortcuts on first launch.
- Copying icons to `%LocalAppData%` so they survive package updates.
- Pre-populating per-user state.

Required PSF artefact: `StartingScriptWrapper.ps1` — copied automatically when
your `-AppOptions` contains a startScript/endScript.

```powershell
$start = New-MsixPsfStartScriptConfig -AppId 'App' `
    -ScriptPath 'createshortcut.ps1' `
    -RunOnce -WaitForScriptToFinish -ExecutionPolicy RemoteSigned

Add-MsixPsfV2 -PackagePath app.msix `
    -Fixups          @() `
    -AppOptions      @($start) `
    -AdditionalFiles 'C:\src\createshortcut.ps1', 'C:\src\Contoso.lnk', 'C:\src\contoso.ico' `
    -Pfx cert.pfx -PfxPassword 'P@ss'
```

`-ExecutionPolicy` gives the scripts of this app a policy of their own. Without it
they run under the policy of the PC, and Windows clients allow no scripts by
default: the app then starts without the script, and nobody gets a message. A
policy that an administrator set with Group Policy comes first.

Switches:

| Switch                  | Effect                                                          |
|-------------------------|------------------------------------------------------------------|
| `-RunOnce`              | Runs only at the first start of each version, for each user. A script that fails counts too. |
| `-WaitForScriptToFinish`| App launch blocks until the script exits.                        |
| `-RunInVirtualEnvironment` | Run inside the package container (vs. on the host).          |
| `-ExecutionPolicy`      | `RemoteSigned`, `Unrestricted` or `Bypass`, for all scripts of the app. |
| `-StopOnScriptError`    | The app does not start when the start script exits with another code than 0, and the user gets a message. Turns `-WaitForScriptToFinish` on. |
| `-ShowWindow`           | Show the PowerShell host window.                                 |
| `-Timeout`              | Seconds before giving up.                                        |
| `-EndScript`            | Returned as `endScript` instead of `startScript`.               |

## Notes

- `applications[].arguments` is the only way to bake CLI args into a Start menu
  shortcut for an MSIX app — the shortcut itself can't carry them.
- Where the policy is `AllSigned` no start or end script runs, signed or not: PSF
  starts it through its own `StartingScriptWrapper.ps1`, which is not signed.
- PSF itself does not look at the exit code of a script. For
  `-StopOnScriptError` the module puts its own `StartingScriptWrapper.ps1` in the
  package, which stops PSF's launcher.
