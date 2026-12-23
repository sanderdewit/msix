# FileRedirectionFixup

Redirects file I/O that would otherwise fail: in the read-only install location of
the package (`C:\Program Files\WindowsApps\…`), or in a folder that the package
holds for another place, such as `C:\ProgramData\<App>`.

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

For the second case, give a trace or a Process Monitor capture to
`Invoke-MsixInvestigation`. The report names each of these folders where the app
could not write (`ACCESS DENIED` or `PATH NOT FOUND`), and
`Invoke-MsixAutoFixFromAnalysis` adds the rule for it. An app that looks for another
program also gets `PATH NOT FOUND`. So that only counts in a folder with the name of
the app, of its publisher, or of a folder in the package. The log names the others.

Do not use it for Chromium-based apps (Chrome, Edge, Electron): they do not work
well with PSF.

What it does not do:

- A DLL that the app saves in a redirected folder does not load.
- A file of the package that the app deletes stays visible.
- When the program is not under `VFS` in the package, the app cannot save a file in
  a folder that it makes itself next to the program: "path not found" (error 3).

## Which folder

`-Base` is a folder of the package. PSF has a name under `VFS` for every other folder
of the PC, also when the package does not hold it:

| The app writes in                 | `-Base`                         |
|-----------------------------------|---------------------------------|
| `C:\Program Files\App`            | `VFS/ProgramFilesX64/App`       |
| `C:\Program Files (x86)\App`      | `VFS/ProgramFilesX86/App`       |
| `C:\Program Files\Common Files\App` | `VFS/ProgramFilesCommonX64/App` |
| `C:\ProgramData\App`              | `VFS/Common AppData/App`        |
| `%LOCALAPPDATA%\App`              | `VFS/Local AppData/App`         |
| `Documents\App`                   | `VFS/Personal/App`              |
| `Desktop\App`                     | `VFS/ThisPCDesktopFolder/App`   |
| `C:\App`                          | `VFS/AppVPackageDrive/App`      |

`Add-MsixPsfV2` takes care of two things that these rules need:

- The package must have a `VFS` folder. When it is not there, the cmdlet adds one with
  a small text file in it.
- In a 32-bit program, PSF calls `C:\Program Files\App`
  `VFS/AppVPackageDrive/Program Files/App`. The cmdlet adds a second rule with that
  name.

With `-PathType knownFolderRelative` you can use the usual names: `Documents/App`,
`Desktop/App`, `ProgramData/App`, `LocalAppData/App` or `RoamingAppData/App`.
`config.json` gets the name from the table.

`-PathType packageDriveRelative` is a third form of PSF, for the drive of the package.
PSF v2026.07.01 does nothing with such a rule, so use `VFS/AppVPackageDrive/App`.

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
  "dll": "VFS\\ProgramFilesX64\\Contoso\\FileRedirectionFixup.dll",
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

What the app saves in `Documents\Contoso` goes to the private folder of the package:

```powershell
$kf = New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative `
    -Base 'Documents/Contoso' -Patterns '.*'
```

```json
"packageRelative": [ { "base": "VFS/Personal/Contoso", "patterns": [".*"] } ]
```

Versions before 0.75.9 wrote this rule in a form that PSF does not read. Run
`Add-MsixPsfV2 -Fixups @()` once on such a package to correct it. The rule starts to
work then, so test the app again.

## Notes

- `dll` is where the file is in the package, without the `32` or `64` in its name.
  Module versions before 0.75.13 wrote only a name, and then PSF searches the package.
  An app did not start when that search failed: with this fixup, another one after it,
  `Set-MsixInstalledLocationVirtualization` and files in `VFS\Common AppData`. Run
  `Add-MsixPsfV2 -Fixups @()` once on such a package to correct it.
- Redirected files are in
  `%LocalAppData%\Packages\<PFN>\LocalCache\Local\Microsoft\WritablePackageRoot\…`
  — readable from outside the container, useful when admins want to retrieve
  user data. `Set-MsixInstalledLocationVirtualization` uses the same folder.
- `-Base ''` stands for the whole package, except its `VFS` folder. To PSF, every
  path on the PC is a path under `VFS`, so with that folder it would also redirect
  what the user saves in, say, Documents.
- TMurgent's fork ships **MFRFixup.dll** as a drop-in replacement with broader
  pattern support; once you have v0.7+ PSF binaries you can switch the
  `dll` field to `MFRFixup.dll` and use the same config shape.
