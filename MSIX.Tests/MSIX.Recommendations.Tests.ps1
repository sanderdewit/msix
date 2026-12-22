BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    function ConvertTo-TestSecureString {
        [OutputType([SecureString])]
        param(
            [Parameter(Mandatory)]
            [string] $Value
        )

        $secure = [System.Security.SecureString]::new()

        foreach ($char in $Value.ToCharArray()) {
            $secure.AppendChar($char)
        }

        $secure.MakeReadOnly()

        return $secure
    }
}

AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Get-MsixDebugRecommendation' -Tag 'Recommendations' {

    It 'Emits a friendlyno-issue message when Findings is empty' {
        $stub = [pscustomobject]@{ PackagePath = 'x.msix'; Findings = @() }
        $out = Get-MsixDebugRecommendation -Report $stub
        ($out -join "`n") | Should -Match 'no issues detected'
    }

    It 'Renders an Add-MsixPsfV2 line for FileRedirectionFixup findings' {
        $stub = [pscustomobject]@{
            PackagePath = 'x.msix'
            Findings    = @(
                [pscustomobject]@{
                    Severity='Warning'; Category='FileRedirectionFixup';
                    Symptom='log files'; AppId='App';
                    Recommendation="-Base 'logs/'"; Evidence='a.log'
                }
            )
        }
        $out = Get-MsixDebugRecommendation -Report $stub
        ($out -join "`n") | Should -Match 'Add-MsixPsfV2'
        ($out -join "`n") | Should -Match 'new-MsixPsfFileRedirectionConfig'
        ($out -join "`n") | Should -Match "-Base 'logs/'"
    }

    It 'the commands for <Name>' -ForEach @(
        @{ Name = 'a denied write in the package folder'; Category = 'FileRedirectionFixup'
           Symptom = "CreateFileW on 'C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\Bob's App\log.txt' returned ACCESS_DENIED"
           Recommendation = 'App writes inside Program Files\WindowsApps (read-only).'
           Commands = 'Set-MsixInstalledLocationVirtualization'; Older = "# *-Fixups @( New-MsixPsfFileRedirectionConfig -Base 'VFS/ProgramFilesX64/Bob''s App/' -Patterns '.*' ) *" }
        @{ Name = 'files that look writable, in the package root'; Category = 'ManifestFix:InstalledLocationVirtualization'
           Symptom = 'x'; Recommendation = "Preferred: ... | Alternative for older builds: Apply FileRedirectionFixup -Base '' -Patterns '.*'"
           Commands = 'Set-MsixInstalledLocationVirtualization'; Older = "# *-Fixups @( New-MsixPsfFileRedirectionConfig -Base '' -Patterns '.*' ) *" }
        @{ Name = 'a denied write somewhere else'; Category = 'FileRedirectionFixup'
           Symptom = "CreateFile on 'C:\Program Files\App\log.txt' returned ACCESS DENIED"; Recommendation = 'App writes to Program Files (denied for non-elevated).'
           Commands = 'Add-MsixPsfV2', 'New-MsixPsfFileRedirectionConfig'; Older = $null }
        @{ Name = 'a denied write under HKLM'; Category = 'RegLegacyFixups'
           Symptom = "RegCreateKeyExW on 'HKLM\SOFTWARE\App' returned ACCESS_DENIED"; Recommendation = 'App requests write/full access to HKLM keys.'
           Commands = 'Add-MsixPsfV2', 'New-MsixPsfRegLegacyConfig'; Older = $null }
    ) {
        $finding = [pscustomobject]@{ Severity = 'Error'; Category = $Category; Symptom = $Symptom; Recommendation = $Recommendation; AppId = $null; Evidence = 'x' }
        $lines = Get-MsixDebugRecommendation -Report ([pscustomobject]@{ PackagePath = 'x.msix'; Findings = @($finding) })
        $errors = $null
        $script = [Management.Automation.Language.Parser]::ParseInput(($lines -join "`n"), [ref]$null, [ref]$errors)
        $errors | Should -BeNullOrEmpty -Because 'the text is a script to run'
        @($script.FindAll({ $args[0] -is [Management.Automation.Language.CommandAst] }, $true) | ForEach-Object { $_.GetCommandName() } |
            Where-Object { $_ -ne 'Read-Host' }) | Should -Be @($Commands)
        ($lines -join "`n") | Should -Not -Match 'WriteVirtualization'
        if ($_.Older) { @($lines -like $_.Older).Count | Should -Be 1 -Because 'PSF is there for older builds, as a comment' }
    }

    It 'Renders -WorkingDirectory for WorkingDirectory findings' {
        $stub = [pscustomobject]@{
            PackagePath = 'x.msix'
            Findings    = @(
                [pscustomobject]@{
                    Severity='Warning'; Category='WorkingDirectory';
                    Symptom='cwd'; AppId='App';
                    Recommendation="workingDirectory='VFS/ProgramFilesX64/A/'"
                    Evidence='ini'
                }
            )
        }
        $out = Get-MsixDebugRecommendation -Report $stub
        ($out -join "`n") | Should -Match "-WorkingDirectory 'VFS/ProgramFilesX64/A/'"
    }

    It 'Substitutes -Pfx but emits a SecureString placeholder for -PfxPassword' {
        $stub = [pscustomobject]@{
            PackagePath = 'x.msix'
            Findings    = @([pscustomobject]@{ Severity='Warning'; Category='FileRedirectionFixup'; Symptom='x'; AppId='A'; Recommendation="-Base 'a/'"; Evidence='b' })
        }
        $secret = 'P@s-DonotLeak-Token'
        $secure = ConvertTo-TestSecureString -Value $secret
        $out = Get-MsixDebugRecommendation -Report $stub -Pfx 'C:\c.pfx' -PfxPassword $secure
        $joined = ($out -join "`n")
        # -Pfx path is interpolated verbatim
        $joined | Should -Match 'C:\\c\.pfx'
        # The literal secret mustnEVER reach the output
        $joined | Should -not -Match ([regex]::Escape($secret))
        # The placeholder must direct the operator to re-supply via Read-Host
        $joined | Should -Match 'Read-Host -AsSecureString'
    }

    It 'numbers each recommendation' {
        $stub = [pscustomobject]@{
            PackagePath = 'x.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Warning'; Category='FileRedirectionFixup'; Symptom='1'; Recommendation="-Base 'a/'" }
                [pscustomobject]@{ Severity='Warning'; Category='WorkingDirectory';     Symptom='2'; Recommendation="workingDirectory='b/'" }
            )
        }
        $out = (Get-MsixDebugRecommendation -Report $stub) -join "`n"
        $out | Should -Match '\[1\]'
        $out | Should -Match '\[2\]'
    }
}
