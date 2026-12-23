BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
}

AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Module contract' -Tag 'ModuleContract' {
    It 'Imports through the manifest with command versions' {
        $module = Get-Module MSIX

        # The manifest is the source of truth — read its version once and
        # compare everything else against it. Pinning a literal version
        # string here forces a test edit on every release bump (it did
        # exactly that at 0.70.0 -> 0.70.2). The functional invariants
        # the test cares about are:
        #   - The module's runtime version matches the .psd1 manifest
        #   - Exported cmdlets carry the same module version
        $manifestPath = Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')
        $manifestData = Import-PowerShellDataFile -Path $manifestPath
        $expectedVersion = $manifestData.ModuleVersion

        # Sanity guard: ensure the version is well-formed (e.g. '0.70.2')
        # so a broken/missing manifest never silently passes the test.
        $expectedVersion | Should -Match '^\d+\.\d+\.\d+(\.\d+)?$'

        $module.Version.ToString() | Should -Be $expectedVersion
        (Get-Command Add-MsixFirewallRule -Module MSIX).Version.ToString() | Should -Be $expectedVersion
    }

    It 'Defines every function once' {
        # Every file is loaded into one scope, so of two functions with the same
        # name only the last one loaded is used. An edit to the other does nothing.
        $root = Split-Path -Path $PSScriptRoot -Parent
        $functions = foreach ($file in Get-ChildItem -LiteralPath $root -Filter 'MSIX.*.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            foreach ($statement in $ast.EndBlock.Statements) {
                if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst]) {
                    [pscustomobject]@{ Name = $statement.Name; At = "$($file.Name):$($statement.Extent.StartLineNumber)" }
                }
            }
        }
        @($functions).Count | Should -BeGreaterThan 300 -Because 'otherwise this test reads the wrong folder'
        $functions | Group-Object -Property Name | Where-Object Count -gt 1 |
            ForEach-Object { "$($_.Name): $($_.Group.At -join ', ')" } | Should -BeNullOrEmpty
    }

    It 'Every test removes the certificates that it makes, with the copy that Windows makes' {
        # Nobody sees that copy, in CurrentUser\CA: a PC that runs these tests had hundreds of them.
        $files = @(Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.Tests.ps1' |
            Where-Object { Select-String -LiteralPath $_.FullName -Pattern 'New-SelfSignedCertificate' -SimpleMatch -Quiet })
        $files.Count | Should -BeGreaterThan 3 -Because 'otherwise this test reads the wrong folder'
        $files | Where-Object { -not (Select-String -LiteralPath $_.FullName -Pattern 'Remove-MsixTestCertificate' -SimpleMatch -Quiet) } |
            ForEach-Object Name | Should -BeNullOrEmpty
    }

    It 'Exports compatibility aliases from the packaged module' {
        $aliases = Get-Command -Module MSIX -CommandType Alias

        $aliases.Name | Should -Contain 'Install-MsixPsfBinaries'
        $aliases.Name | Should -Contain 'New-MsixPsfArguments'
        $aliases.Name | Should -Contain 'Get-MsixProcMonFailures'
    }

    It 'Exports plural manifest application reader as a real function' {
        $cmd = Get-Command Get-MsixManifestApplications -Module MSIX

        $cmd.CommandType | Should -Be 'Function'
    }
}

Describe 'Export source-of-truth contract (issue #41)' -Tag 'ModuleContract' {
    # msix.psd1's FunctionsToExport / AliasesToExport is the authoritative
    # list. MSIX.psm1 just does `Export-ModuleMember -Function * -Alias *`
    # so the manifest is the gate. These tests assert the two are in
    # lockstep so a new public function declared in the manifest must
    # also exist in the module's loaded surface, and vice versa.

    BeforeAll {
        $script:Manifest = Import-PowerShellDataFile -Path (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1'))
        $script:Loaded   = Get-Command -Module MSIX
        $script:LoadedFunctions = @($script:Loaded | Where-Object { $_.CommandType -eq 'Function' } | Select-Object -ExpandProperty Name)
        $script:LoadedAliases   = @($script:Loaded | Where-Object { $_.CommandType -eq 'Alias'    } | Select-Object -ExpandProperty Name)
    }

    It 'FunctionsToExport in psd1 lists every function the module actually exports' {
        $declared = @($script:Manifest.FunctionsToExport)
        $missingInManifest = @($script:LoadedFunctions | Where-Object { $_ -notin $declared })
        $missingInManifest.Count | Should -Be 0 -Because (
            'Functions exported at runtime but NOT in psd1 FunctionsToExport: ' +
            ($missingInManifest -join ', '))
    }

    It 'Every name in psd1 FunctionsToExport resolves to a real loaded function' {
        $declared = @($script:Manifest.FunctionsToExport)
        $undefined = @($declared | Where-Object { $_ -notin $script:LoadedFunctions })
        $undefined.Count | Should -Be 0 -Because (
            'Declared in psd1 FunctionsToExport but no such function loaded: ' +
            ($undefined -join ', '))
    }

    It 'AliasesToExport in psd1 lists every alias the module actually exports' {
        $declared = @($script:Manifest.AliasesToExport)
        $missingInManifest = @($script:LoadedAliases | Where-Object { $_ -notin $declared })
        $missingInManifest.Count | Should -Be 0 -Because (
            'Aliases exported at runtime but NOT in psd1 AliasesToExport: ' +
            ($missingInManifest -join ', '))
    }

    It 'Every name in psd1 AliasesToExport resolves to a real loaded alias' {
        $declared = @($script:Manifest.AliasesToExport)
        $undefined = @($declared | Where-Object { $_ -notin $script:LoadedAliases })
        $undefined.Count | Should -Be 0 -Because (
            'Declared in psd1 AliasesToExport but no such alias loaded: ' +
            ($undefined -join ', '))
    }

    It 'MSIX.psm1 uses wildcard Export-ModuleMember (no hand-maintained explicit list)' {
        # Source-level guard so the explicit list never re-appears via a
        # well-intentioned PR. The wildcard form is what makes the
        # manifest the source of truth.
        $src = Get-Content -LiteralPath (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\msix.psm1')) -Raw
        $src | Should -Match 'Export-ModuleMember\s+-Function\s+\*\s+-Alias\s+\*'
        # And the old explicit-array form must NOT appear.
        $src | Should -Not -Match 'Export-ModuleMember\s+-Function\s+@\('
    }
}

Describe 'Approved-verb contract (issue #101; CONTRIBUTING "Approved verbs only")' -Tag 'ModuleContract' {
    # CONTRIBUTING.md mandates Verb-MsixNoun with a verb from Get-Verb, so a
    # bad name fails CI rather than code review. An unapproved verb also makes
    # Import-Module emit a noisy warning for every consumer.

    It 'every exported function uses an approved PowerShell verb' {
        $approved = (Get-Verb).Verb
        $manifest = Import-PowerShellDataFile -Path (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1'))
        $bad = @($manifest.FunctionsToExport | Where-Object { ($_ -split '-', 2)[0] -notin $approved })
        $bad | Should -BeNullOrEmpty -Because "these exported functions use unapproved verbs (see Get-Verb): $($bad -join ', ')"
    }

    It 'every exported function follows the Verb-MsixNoun naming pattern' {
        $manifest = Import-PowerShellDataFile -Path (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1'))
        $offPattern = @($manifest.FunctionsToExport | Where-Object { $_ -notmatch '^[A-Z][a-z]+-Msix[A-Za-z0-9]+$' })
        $offPattern | Should -BeNullOrEmpty -Because "these exported functions do not match Verb-MsixNoun: $($offPattern -join ', ')"
    }
}
