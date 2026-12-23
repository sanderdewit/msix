# EnvVarFixup

Gives the packaged app the environment variables it asks for, without needing a
wrapper script.

## When to use

- App reads `%MY_APP_HOME%` or `%MY_APP_MODE%` and you want a stable value.
- You're packaging a CLI tool that expects PATH-style additions but the legacy
  installer used to write them into `HKLM\Environment` (which is now sandboxed).
- You need different behaviour per packaged build (test/staging/prod).

## Example

```powershell
$env = New-MsixPsfEnvVarConfig -Variables @{
    APP_MODE     = 'packaged'
    APP_HOME     = 'C:\Program Files\WindowsApps\Contoso.App\app'
    LANG_DEFAULT = 'en-US'
}

Add-MsixPsfV2 -PackagePath app.msix -Fixups @($env) `
    -Pfx cert.pfx -PfxPassword 'P@ss'
```

Generated:

```json
{
  "dll": "VFS\\ProgramFilesX64\\Contoso\\EnvVarFixup.dll",
  "config": {
    "envVars": [
      { "name": "APP_MODE", "value": "packaged", "useregistry": "false" },
      { "name": "APP_HOME", "value": "C:\\Program Files\\WindowsApps\\Contoso.App\\app", "useregistry": "false" },
      { "name": "LANG_DEFAULT", "value": "en-US", "useregistry": "false" }
    ]
  }
}
```

## Notes

- `Add-MsixPsfV2` and `New-MsixPsfConfig` write the list above from the table
  you pass. Module versions before 0.75.7 wrote the table itself, and PSF then
  did not load the fixup. Run `Add-MsixPsfV2 -Fixups @()` once on such a package
  to correct it.
- PSF answers the app's own request for a variable. Other processes on the host
  see whatever the OS provides.
- If you want PATH manipulation, prepend rather than overwrite — the host's
  PATH is still merged in for child processes.
