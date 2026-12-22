# FileRedirectionFixup

Redirects file I/O that would otherwise fail because the target lives inside
the read-only package install location (`C:\Program Files\WindowsApps\…`).

**Reference:** [Package Support Framework](https://learn.microsoft.com/windows/msix/psf/package-support-framework)

## When to use

First see if `Set-MsixInstalledLocationVirtualization` is enough. For an app that
writes in its own folder (`ACCESS DENIED` under
`C:\Program Files\WindowsApps\<package>`) that manifest setting does the same
without PSF, on Windows 10 2004 and later, and a DLL that the app saves there
also loads. Use this fixup when:

- the package must also work on Windows 10 before 2004;
- the app writes to a fixed path such as `C:\Program Files\<App>` or
  `C:\ProgramData\<App>`. The manifest setting does not cover those.

Do not use it for Chromium-based apps (Chrome, Edge, Electron): they do not work
well with PSF.

What it does not do:

- A DLL that the app saves in a redirected folder does not load.
- A file of the package that the app deletes stays visible.
- When the program is not under `VFS` in the package, PSF only redirects files in
  folders that are in the package. A file in a folder that the app makes itself
  fails with "path not found" (error 3).

## Three modes

| Mode                  | What it does                                                                 |
|-----------------------|-------------------------------------------------------------------------------|
| `packageRelative`     | Redirects writes to a path INSIDE the package back to per-user storage.       |
| `packageDriveRelative`| Redirects writes to a drive-rooted path (`C:\App\logs`).                      |
| `knownFolderRelative` | Redirects writes inside a known folder (Documents, AppData, …).               |

## Examples

### Per-package: redirect log files

```powershell
$frf = New-MsixPsfFileRedirectionConfig `
    -Base 'VFS/ProgramFilesX64/Contoso/' `
    -Patterns '.*\.log', '.*\.tmp', '.*\.cache'

Add-MsixPsfV2 -PackagePath app.msix -Fixups @($frf) `
    -Pfx cert.pfx -PfxPassword 'P@ss'
```

Generated `config.json` snippet:

```json
{
  "dll": "FileRedirectionFixup.dll",
  "config": {
    "redirectedPaths": {
      "packageRelative": [
        { "base": "VFS/ProgramFilesX64/Contoso/", "patterns": [".*\\.log", ".*\\.tmp", ".*\\.cache"] }
      ]
    }
  }
}
```

### Multiple bases

Supply multiple fixup hashtables (or extend the helper output):

```powershell
$logs = New-MsixPsfFileRedirectionConfig -Base 'logs/'   -Patterns '.*\.log'
$ini  = New-MsixPsfFileRedirectionConfig -Base 'config/' -Patterns '.*\.ini'
Add-MsixPsfV2 -PackagePath app.msix -Fixups @($logs, $ini) -Pfx ... -PfxPassword ...
```

### Known-folder redirect

```powershell
$kf = New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative `
    -Base 'Documents' -Patterns '.*\.csv'
```

## Notes

- Files redirected from a folder of the package are in
  `%LocalAppData%\Packages\<PFN>\LocalCache\Local\Microsoft\WritablePackageRoot\…`
  — readable from outside the container, useful when admins want to retrieve
  user data. `Set-MsixInstalledLocationVirtualization` uses the same folder.
- `-Base ''` stands for the whole package, except its `VFS` folder. To PSF, every
  path on the PC is a path under `VFS`, so with that folder it would also redirect
  what the user saves in, say, Documents.
- TMurgent's fork ships **MFRFixup.dll** as a drop-in replacement with broader
  pattern support; once you have v0.7+ PSF binaries you can switch the
  `dll` field to `MFRFixup.dll` and use the same config shape.
