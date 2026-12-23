# Reference playbook — Notepad++ with NppShell sparse shell extension.
# Drives a deterministic one-shot fix sequence for Notepad++ MSIX packages
# that ship NppShell as an inner sparse package.
#
# Returned hashtable is consumed by the playbook bus
# (Get-MsixPlaybook / Find-MsixPlaybook / Invoke-MsixPlaybook).

@{
    Name        = 'Notepad++'
    Description = 'Merge NppShell sparse package, declare modern context menu, let Notepad++ write in its own folder (plugins, themes, userDefineLangs), strip uninstaller artefacts.'

    # The program alone: whoever repackages the app chooses the identity name,
    # and the publisher is that of their own certificate.
    Match = @{
        ExecutableLeaf = '^notepad\+\+\.exe$'
    }

    Steps = @(
        @{ Cmdlet = 'Import-MsixSparseShellExtension'
           Args   = @{
               NestedPackagePath = 'VFS\ProgramFilesX64\Notepad++\contextMenu\NppShell.msix'
           }
        }

        # Plugins, themes and languages that the user adds go next to the
        # program, where Windows denies an app to write.
        @{ Cmdlet = 'Set-MsixInstalledLocationVirtualization'; Args = @{} }

        @{ Cmdlet = 'Remove-MsixUpdaterArtifact';    Args = @{} }
        @{ Cmdlet = 'Remove-MsixUninstallerArtifact'; Args = @{} }
    )
}
