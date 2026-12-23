# TraceFixup

Adds a tracer DLL that logs the filesystem and registry calls of an app that
fail, to the OS debug stream. You can watch them in
[DebugView](https://learn.microsoft.com/sysinternals/downloads/debugview) while
the app runs, and `Get-MsixCompatibilityReport` reads the log that DebugView
saves.

**Reference:** [Use the Trace Fixup](https://learn.microsoft.com/windows/msix/psf/package-support-framework#use-the-trace-fixup)

## When to use

- ProcMon's signal-to-noise ratio is too low.
- You can't easily get ProcMon onto the target machine.
- You want a quick "what is the app actually trying to do" log without
  setting up filters.

## From a trace to a fixed package

```powershell
$pw = Read-Host -AsSecureString

# 1. A copy of the package with the tracer in it. Install that one.
Add-MsixDiagnosticTrace -PackagePath app.msix -OutputPath app-trace.msix -Pfx cert.pfx -PfxPassword $pw
Add-AppxPackage app-trace.msix

# 2. Start DebugView, and after that the app. Do what does not work.
Install-MsixDebugView
Start-Process (Resolve-MsixDebugViewPath)

# 3. In DebugView: File > Save As, for example C:\logs\app.log

# 4. What the log shows, and a package without the tracer that solves it
$report = Get-MsixCompatibilityReport -PackagePath app.msix -TraceLogPath C:\logs\app.log
$report.Findings | Format-Table Category, Symptom
Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath app-fixed.msix -Pfx cert.pfx -PfxPassword $pw

# 5. Both have the same version, so first remove the one with the tracer
Get-AppxPackage Contoso.App | Remove-AppxPackage
Add-AppxPackage app-fixed.msix
```

About DebugView:

- Its own settings are fine, and it needs no administrator rights. In the menu
  **Capture**, both **Capture Win32** and **Capture Events** have to be on. They
  are, so don't press Ctrl+E: that turns the second one off. Leave **Options >
  Force Carriage Returns** on as well.
- Trace one app at a time. DebugView shows the text of every program, and when
  two of them write at the same moment, some lines get lost.
- `dbgview64.exe /l C:\logs\app.log` writes the log while the app runs. That file
  is fine too.

A log without any call of the tracer gives a warning. Then the app did not start,
it is not the copy with the tracer, or DebugView was not running yet.

AutoFix does not solve every finding. For `WorkingDirectory`, the app looks for a file
in the folder in which it was started. Which folder that has to be, only you know:
[Working directory](fixup-WorkingDirectory.md#working-directory).

## What the log looks like

PSF writes a call in many pieces, and DebugView makes a line of each piece.
`Get-MsixTraceOutput -Path C:\logs\app.log` makes one object of them again. This is
an app that may not create its own log file (some lines left out):

```
NtCreateFile:
 Path=
\??\C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\app.log
 Access=40100080
 Result=Failure
 Status=C0000022 (Access Denied)
 Calling Module=C:\Windows\System32\KERNELBASE.dll
CreateFile:
 Path=C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\app.log
 Access=40000000
 Result=Failure
 Calling Module=C:\Program Files\WindowsApps\App_1.0.0.0_x64__abc\app.exe
```

The app called `CreateFile`, and Windows itself called `NtCreateFile` to do it. Only
the second one says why it failed.

Not in the log:

- a DLL that is missing
- why the app could not write a file whose name ends in `.dll`
- a call with a name that PSF cannot write, for example with Chinese or Russian
  letters. A warning says how many calls that were.
- why a call failed, on a Windows in a language with such letters, according to the
  source of PSF. A warning says so. A log from an English Windows does have it.

## Manual / fine-grained

```powershell
$tr = New-MsixPsfTraceConfig `
    -FilesystemLevel allFailures `
    -RegistryLevel   unexpectedFailures
Add-MsixPsfV2 -PackagePath app.msix -Fixups @($tr) `
    -Pfx cert.pfx -PfxPassword $pw
```

Levels:

| Level                | Meaning                                                              |
|----------------------|----------------------------------------------------------------------|
| `allFailures`        | Every call that failed                                               |
| `unexpectedFailures` | Not when a file, folder, key or value is not there, or exists already |
| `ignore`             | Don't trace this category                                            |

`Add-MsixDiagnosticTrace` uses `allFailures` for both. The report needs that for the
filesystem: an app that looks for its files in the wrong folder gets "not found", and
so does one that writes to a folder that is only in the package.

## Notes

- Don't ship a TraceFixup-instrumented build to production — it's verbose
  enough to slow the app and leaks function-level paths to anyone running
  DebugView on the box.
