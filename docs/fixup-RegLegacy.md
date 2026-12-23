# RegLegacyFixups

Modifies how packaged code interacts with the registry, primarily to relax
access masks on keys the OS would otherwise mark write-only-via-redirect.

**Reference:** [PSF integration with MPT](https://learn.microsoft.com/windows/msix/psf/psf-integration-with-mpt)

## When to use

- App opens an HKLM key with `KEY_ALL_ACCESS` and crashes/exits immediately.
- App stops because it may not delete a key.

Both show as `ACCESS DENIED` in a trace. The fixup does nothing for a key that is
not there (`NAME NOT FOUND`): PSF adds no keys. Apps look for many keys that do not
exist, and most of them go on without.

## Supported types

| `-Type`             | Effect                                                   |
|---------------------|----------------------------------------------------------|
| `ModifyKeyAccess`   | Asks Windows for less access than the app does (default) |
| `FakeDelete`        | Reports success when the app may not delete a key        |
| `DeletionMarker`    | Lets the app see a key as deleted                        |
| `Hklm2Hkcu`         | Sends every key that the app creates under HKLM to HKCU; PSF has no patterns for this one |

`-Access` goes with `ModifyKeyAccess`:

| Access option       | Effect                                                  |
|---------------------|----------------------------------------------------------|
| `Full2RW`           | `KEY_ALL_ACCESS` → `KEY_READ \| KEY_WRITE`               |
| `Full2R`            | `KEY_ALL_ACCESS` → `KEY_READ`                            |
| `Full2MaxAllowed`   | `KEY_ALL_ACCESS` → `MAXIMUM_ALLOWED`                     |
| `RW2R`              | RW masks → READ                                          |
| `RW2MaxAllowed`     | RW masks → `MAXIMUM_ALLOWED`                             |

## Example

```powershell
$reg = New-MsixPsfRegLegacyConfig `
    -Hive HKLM `
    -Access Full2MaxAllowed `
    -Patterns 'SOFTWARE\Contoso\*', 'SOFTWARE\WOW6432Node\Contoso\*'

Add-MsixPsfV2 -PackagePath app.msix -Fixups @($reg) `
    -Pfx cert.pfx -PfxPassword 'P@ss'
```

Generated:

```json
{
  "dll": "VFS\\ProgramFilesX64\\Contoso\\RegLegacyFixups.dll",
  "config": [
    {
      "remediation": [
        {
          "type": "ModifyKeyAccess",
          "hive": "HKLM",
          "patterns": ["SOFTWARE\\\\Contoso(\\\\.*)?", "SOFTWARE\\\\WOW6432Node\\\\Contoso(\\\\.*)?"],
          "access": "Full2MaxAllowed"
        }
      ]
    }
  ]
}
```

## Notes

- PSF wants a regular expression for the whole key path. `Add-MsixPsfV2` and
  `New-MsixPsfConfig` make one from a path with `*`; `\*` at the end stands for the
  key itself and everything under it. An expression of your own needs double
  backslashes: `'SOFTWARE\\(Contoso|Fabrikam).*'`.
- Module versions before 0.75.7 wrote these settings in another form, and PSF
  then did not load the fixup. Run `Add-MsixPsfV2 -Fixups @()` once on such a
  package to correct it.
- HKLM stays read-only: `ModifyKeyAccess` lets the app open its keys, and a write
  to a key that the package holds still fails with access denied, also for an
  administrator. No manifest setting changes that;
  `Set-MsixRegistryWriteVirtualization` is about HKCU. With `-Type Hklm2Hkcu` a key
  that the app creates (`RegCreateKeyEx`) goes to HKCU. It starts empty, also when
  the package holds that key with values. A key that the app only opens for
  writing (`RegOpenKeyEx`) stays denied. For genuine per-machine state, ship a
  separate config script.
