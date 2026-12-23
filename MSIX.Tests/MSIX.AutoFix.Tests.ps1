BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# Behavioural tests for the auto-fix planner (MSIX.AutoFix.ps1):
# Invoke-MsixAutoFixFromAnalysis turns an analysis report into an ordered plan
# of remediation stages. These were previously scattered across the
# issue/version-named files MSIX.v0_11 and MSIX.Issue28 (see issue #88).

Describe 'Invoke-MsixAutoFixFromAnalysis planner' -Tag 'AutoFix' {

    It 'returns an empty plan when there are no findings' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @()
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        $r.Plan.Count | Should -Be 0
    }

    It 'Plans RemoveUninstallers when an UninstallerArtifact finding exists' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Warning'; Category='UninstallerArtifact'; Symptom='x'; Recommendation='y'; Evidence='z' }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        $r.Plan.Stage | Should -Contain 'RemoveUninstallers'
    }

    It 'Plans manifest fixes from ManifestFix:* findings' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Info'; Category='ManifestFix:InstalledLocationVirtualization'; Symptom='x'; Recommendation='y'; Evidence='z' }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        $r.Plan.Stage | Should -Be @('InstalledLocationVirtualization')
    }

    It 'Skips PSF when -PreferManifestOverPsf and a manifest fix covers the same symptom' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Info'; Category='ManifestFix:InstalledLocationVirtualization'; Symptom='x'; Recommendation='y'; Evidence='z' }
            )
            SuggestedFixups = @( New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log' )
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun -PreferManifestOverPsf $true
        $r.Plan.Stage | Should -Not -Contain 'InjectPsf'
    }

    It 'Includes PSF when -PreferManifestOverPsf $false' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Info'; Category='ManifestFix:InstalledLocationVirtualization'; Symptom='x'; Recommendation='y'; Evidence='z' }
            )
            SuggestedFixups = @( New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log' )
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun -PreferManifestOverPsf $false
        $r.Plan.Stage | Should -Contain 'InjectPsf'
    }

    It 'Skips StartupTask when -StartupTaskAppId / -StartupTaskName missing' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Info'; Category='ManifestFix:StartupTask'; Symptom='x'; Recommendation='y'; Evidence='z' }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        $r.Plan.Stage | Should -Not -Contain 'StartupTask'
    }

    It 'Plans StartupTask when params supplied' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Severity='Info'; Category='ManifestFix:StartupTask'; Symptom='x'; Recommendation='y'; Evidence='z' }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun `
            -StartupTaskAppId 'App' -StartupTaskName 'Demo'
        $r.Plan.Stage | Should -Contain 'StartupTask'
    }

    It 'Plans certificate declarations only when -DeclarePackageCertificates is passed (issue #120)' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{
                    Severity = 'Info'; Category = 'ManifestFix:PackageCertificate'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'Certs\ca.cer'
                    CertificateEntries = @([pscustomobject]@{
                        RelativePath = 'Certs\ca.cer'; FileName = 'ca.cer'; SizeBytes = 10
                        AlreadyDeclared = $false; CanAutoFix = $true
                    })
                }
            )
            SuggestedFixups = @()
        }
        # Without the opt-in switch: trust decision, no stage planned.
        $r1 = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        @($r1.Plan | Where-Object Stage -eq 'DeclarePackageCertificates') | Should -BeNullOrEmpty

        # With the opt-in switch: stage planned.
        $r2 = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun -DeclarePackageCertificates -PackageCertificateStore CA
        $r2.Plan.Stage | Should -Contain 'DeclarePackageCertificates'
    }
    It 'Plans packaged service declarations when service entries are auto-fixable' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{
                    Severity = 'Warning'; Category = 'ManifestFix:PackagedService'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'z'
                    ServiceEntries = @([pscustomobject]@{
                        Name = 'Svc'; VfsExecutable = 'VFS\ProgramFilesX64\App\svc.exe'
                        StartupType = 'auto'; StartAccount = 'localService'; Dependencies = @(); CanAutoFix = $true
                    })
                }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        $r.Plan.Stage | Should -Contain 'AddPackagedServices'
    }

    It 'Plans shell handler extensions when registry handlers resolve to package DLLs' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{
                    Severity = 'Warning'; Category = 'ManifestFix:ShellHandlerExtension'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'z'
                    ShellHandlerEntries = @([pscustomobject]@{
                        Kind = 'Preview'; FileType = '.lab'; FtaName = 'labpreview'
                        Clsid = '{11112222-3333-4444-5555-666677778888}'
                        VfsDllPath = 'VFS\ProgramFilesX64\App\Preview.dll'; CanAutoFix = $true
                    })
                }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun
        $r.Plan.Stage | Should -Contain 'AddShellHandlerExtensions'
    }

    It 'Plans a VC runtime package dependency when requested' {
        $stub = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Category = 'VcRuntime'; Severity = 'Warning'; Symptom = '.'; Recommendation = '.'; Evidence = 'vcruntime140.dll'; AppId = $null }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $stub -DryRun -VcRuntimeAsPackageDependency -VcRuntimeMinVersion '14.0.33321.0'
        $r.Plan.Stage | Should -Contain 'AddVcRuntimePackageDependency'
        $r.Plan.Stage | Should -Not -Contain 'BundleVcRuntimes'
    }

    Context '-AddAppIsolation' {

        BeforeAll {
            $finding = { param($category, $more = @{ Evidence = '.' }) [pscustomobject](@{ Category = $category; Severity = 'Warning'; Symptom = '.'; Recommendation = '.'; AppId = 'App' } + $more) }
            $clsid = '11112222-3333-4444-5555-666677778888'
            $script:IsolationReport = [pscustomobject]@{
                PackagePath     = 'C:\nope.msix'
                SuggestedFixups = @((New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log'), (New-MsixPsfEnvVarConfig -Variables @{ A = 'b' }))
                Findings        = @(
                    & $finding 'PSF'
                    & $finding 'NestedPackage' @{ Evidence = 'App\Inner.msix' }
                    & $finding 'ShellExt' @{ ShellEntries = @([pscustomobject]@{ Type = 'ShellExt'; Target = '*'; HandlerName = 'Menu'; Clsid = $clsid; DllPath = 'x'; VfsDllPath = 'App\ext.dll' }) }
                    & $finding 'ManifestFix:ShellHandlerExtension' @{ ShellHandlerEntries = @([pscustomobject]@{ Kind = 'Preview'; FileType = '.lab'; FtaName = 'lab'; Clsid = $clsid; VfsDllPath = 'App\ext.dll'; CanAutoFix = $true }) }
                    & $finding 'ComServer' @{ ComEntries = @([pscustomobject]@{ Clsid = '11112222-3333-4444-5555-666677779999'; ServerType = 'InProc'; VfsDllPath = 'App\ext.dll'; ThreadingModel = 'Both' }) }
                    & $finding 'ManifestFix:PackagedService' @{ ServiceEntries = @([pscustomobject]@{ Name = 'Svc'; VfsExecutable = 'App\svc.exe'; StartupType = 'auto'; StartAccount = 'localService'; Dependencies = @(); CanAutoFix = $true }) }
                )
            }
            function script:Get-IsolationPlan {
                param($Report, [hashtable]$With)
                $out = Invoke-MsixAutoFixFromAnalysis -Report $Report -DryRun -AddAppIsolation @With 6>&1
                $script:Log = $out | Where-Object { $_ -is [System.Management.Automation.InformationRecord] } | Out-String -Width 4096
                @($out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }).Plan
            }
        }

        It 'comes last, after everything that <Name> can have' -ForEach @(
            @{ Name = 'a plain AppContainer'; With = @{}
               Stages = 'InjectPsf', 'AddAppIsolation'
               Skipped = 'AddPackagedServices', 'ImportSparseShellExtension', 'AddLegacyContextMenu', 'AddShellHandlerExtensions', 'AddComServer' }
            @{ Name = 'a silo'; With = @{ IsolationMode = 'AppSilo' }
               Stages = 'ImportSparseShellExtension', 'AddLegacyContextMenu', 'StripLegacyShellRegistry', 'AddShellHandlerExtensions', 'AddComServer', 'InjectPsf', 'AddAppIsolation'
               Skipped = @('AddPackagedServices') }
            @{ Name = 'a silo without its COM server'; With = @{ IsolationMode = 'AppSilo'; RemoveComServerForIsolation = $true }
               Stages = 'InjectPsf', 'AddAppIsolation'
               Skipped = 'AddPackagedServices', 'ImportSparseShellExtension', 'AddLegacyContextMenu', 'AddShellHandlerExtensions', 'AddComServer' }
        ) {
            $plan = Get-IsolationPlan $script:IsolationReport $With
            $plan.Stage | Should -Be $Stages
            @([regex]::Matches($script:Log, 'Skipping (\w+):') | ForEach-Object { $_.Groups[1].Value }) | Should -Be $Skipped
        }

        It 'injects PSF without its file redirection' {
            $plan = Get-IsolationPlan $script:IsolationReport @{}
            @(($plan | Where-Object Stage -eq 'InjectPsf').Steps.Args.Fixups).dll | Should -Be @('EnvVarFixup.dll')
            $script:Log | Should -Match 'Skipping the file redirection of PSF'
            $without = Invoke-MsixAutoFixFromAnalysis -Report $script:IsolationReport -DryRun 6>$null
            @(($without.Plan | Where-Object Stage -eq 'InjectPsf').Steps.Args.Fixups).dll | Should -Be @('FileRedirectionFixup.dll', 'EnvVarFixup.dll')
        }

        It 'passes on -IsolationCapabilities, also an empty list' {
            $report = [pscustomobject]@{ PackagePath = 'C:\nope.msix'; Findings = @(); SuggestedFixups = @() }
            foreach ($caps in @(), @('internetClient')) {
                $step = (Get-IsolationPlan $report @{ IsolationMode = 'AppSilo'; IsolationCapabilities = $caps }).Steps[0]
                $step.Args.ContainsKey('Capabilities') | Should -BeTrue
                @($step.Args.Capabilities) | Should -Be $caps
            }
            (Get-IsolationPlan $report @{ IsolationMode = 'AppSilo' }).Steps[0].Args.ContainsKey('Capabilities') | Should -BeFalse -Because 'Add-MsixAppIsolation has its own default'
        }

        It 'does not isolate an app with a COM server in AppContainer mode, unless it may take it out' {
            $report = [pscustomobject]@{ PackagePath = 'C:\nope.msix'; Findings = @(& $finding 'IsolationBlockedByComServer'); SuggestedFixups = @() }
            Get-IsolationPlan $report @{} | Should -BeNullOrEmpty
            $script:Log | Should -Match 'Skipping AddAppIsolation: .*windows\.comServer.*-IsolationMode AppSilo.*-RemoveComServerForIsolation'
            (Get-IsolationPlan $report @{ IsolationMode = 'AppSilo' }).Stage | Should -Be @('AddAppIsolation')
            (Get-IsolationPlan $report @{ RemoveComServerForIsolation = $true }).Stage | Should -Be @('AddAppIsolation')
        }
    }
}

# From package and trace to report, plan and fixed package. Measured in Windows
# Sandbox: an app can write in its own folder with
# uap10:InstalledLocationVirtualization, not with
# desktop6:FileSystemWriteVirtualization, and no manifest setting opens HKLM.
Describe 'AutoFix lets the app write in its own folder' -Tag 'Integration' {

    BeforeAll {
        . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
        $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
        $script:Work = Join-Path -Path $TestDrive -ChildPath 'writes'
        $null = New-Item -ItemType Directory -Path $script:Work -Force
        $script:Reports = @{}

        # The report on a package with these files and this trace; made once.
        function script:Get-WriteReport {
            param([string[]]$Files, [string[]]$Trace)
            $key = ($Files + $Trace) -join '|'
            if (-not $script:Reports.ContainsKey($key)) {
                $name = Join-Path $script:Work "app$($script:Reports.Count)"
                $payload = @(foreach ($f in $Files) { @{ Path = "VFS\ProgramFilesX64\App\$f"; Content = 'x' } })
                $source = @{ PackagePath = (New-MsixTestFixture -OutputPath "$name.msix" -Files $payload).PackagePath }
                if ($Trace) {
                    $source.TraceLogPath = "$name.log"
                    Set-Content -LiteralPath $source.TraceLogPath -Encoding UTF8 -Value @($Trace | ForEach-Object { "[00:00:01.234 8472:A1B] $_" })
                }
                $script:Reports[$key] = Get-MsixCompatibilityReport @source 6>$null
            }
            return $script:Reports[$key]
        }
    }
    BeforeEach {
        if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' }
        $script:Applied = @()
        Mock -ModuleName MSIX Add-MsixPsfV2 {
            foreach ($f in $Fixups) { $script:Applied += "$($f.dll) $($f.config.redirectedPaths.packageRelative | ForEach-Object { $_.base })".Trim() }
        }
    }

    It '<Name>' -ForEach @(
        @{ Name = 'files that look writable: the manifest setting'
           Files = 'app.log'; Stages = 'InstalledLocationVirtualization' }
        @{ Name = 'a denied write in a trace: the manifest setting'
           Trace = 'CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED'
           Stages = 'InstalledLocationVirtualization' }
        @{ Name = 'a denied write in C:\ProgramData\App: PSF for that folder'
           Trace = 'CreateFileW: C:\ProgramData\App\log.txt -> ACCESS_DENIED'
           Stages = 'InjectPsf'; Psf = 'FileRedirectionFixup.dll VFS/Common AppData/App/' }
        @{ Name = 'C:\Program Files\App, which is only in the package: PSF for that folder'
           Trace = 'CreateFileW: C:\Program Files\App\log.txt -> PATH_NOT_FOUND'
           Stages = 'InjectPsf'; Psf = 'FileRedirectionFixup.dll VFS/ProgramFilesX64/App/' }
        @{ Name = 'its own folder and those two: the setting for the first, PSF for the others'
           Trace = 'CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\App\Data\log.txt -> ACCESS_DENIED', 'CreateFileW: C:\ProgramData\App\log.txt -> ACCESS_DENIED', 'CreateFileW: C:\Program Files\App\log.txt -> PATH_NOT_FOUND'
           Stages = 'InstalledLocationVirtualization', 'InjectPsf'; Psf = 'FileRedirectionFixup.dll VFS/Common AppData/App/', 'FileRedirectionFixup.dll VFS/ProgramFilesX64/App/' }
        @{ Name = 'its own folder and the same folder outside the package: both'
           Trace = 'CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED', 'CreateFileW: C:\Program Files\App\log.txt -> PATH_NOT_FOUND'
           Stages = 'InstalledLocationVirtualization', 'InjectPsf'; Psf = 'FileRedirectionFixup.dll VFS/ProgramFilesX64/App/' }
        @{ Name = 'a plugin folder: the manifest setting'
           Files = 'plugins\tool\tool.dll'; Stages = 'InstalledLocationVirtualization' }
        @{ Name = 'a denied write under HKLM: PSF, and no manifest setting'
           Trace = 'RegCreateKeyExW: HKLM\SOFTWARE\App -> ACCESS_DENIED'
           Stages = 'InjectPsf'; Psf = 'RegLegacyFixups.dll' }
        @{ Name = 'all of it: the setting once, and PSF for HKLM only'
           Files = 'app.log', 'plugins\tool\tool.dll'
           Trace = 'CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED', 'RegCreateKeyExW: HKLM\SOFTWARE\App -> ACCESS_DENIED'
           Stages = 'InstalledLocationVirtualization', 'InjectPsf'; Psf = 'RegLegacyFixups.dll' }
        @{ Name = '-LegacyPluginFix: PSF for the plugin folder, the setting for the rest'
           Files = 'app.log', 'plugins\tool\tool.dll'; With = @{ LegacyPluginFix = $true }
           Stages = 'InstalledLocationVirtualization', 'PluginDirectory'; Psf = 'FileRedirectionFixup.dll VFS/ProgramFilesX64/App/plugins' }
        @{ Name = '-AddAppIsolation: the setting, as an isolated app can write with it too, and no PSF'
           Files = 'app.log', 'plugins\tool\tool.dll'; With = @{ AddAppIsolation = $true }
           Trace = 'CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED'
           Stages = 'InstalledLocationVirtualization', 'AddAppIsolation' }
        @{ Name = '-PreferManifestOverPsf $false, files that look writable: PSF for their folder'
           Files = 'app.log'; With = @{ PreferManifestOverPsf = $false }
           Stages = 'InjectPsf'; Psf = 'FileRedirectionFixup.dll VFS/ProgramFilesX64/App/' }
        @{ Name = '-PreferManifestOverPsf $false, a denied write: PSF for that folder'
           Trace = 'CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\App\Data\log.txt -> ACCESS_DENIED'; With = @{ PreferManifestOverPsf = $false }
           Stages = 'InjectPsf'; Psf = 'FileRedirectionFixup.dll App/Data/' }
        @{ Name = '-PreferManifestOverPsf $false, a plugin folder: PSF for it'
           Files = 'plugins\tool\tool.dll'; With = @{ PreferManifestOverPsf = $false }
           Stages = 'PluginDirectory'; Psf = 'FileRedirectionFixup.dll VFS/ProgramFilesX64/App/plugins' }
    ) {
        # From $_: a case leaves out what it has not.
        $case    = $_
        $options = if ($case.With) { $case.With } else { @{} }
        $fixed   = Join-Path $script:Work 'fixed.msix'
        $r = Invoke-MsixAutoFixFromAnalysis -Report (Get-WriteReport -Files $case.Files -Trace $case.Trace) @options -OutputPath $fixed -SkipSigning -Confirm:$false 6>$null

        # The package has no alias, so there is a stage for that too.
        @($r.Plan.Stage | Where-Object { $_ -ne 'AddAliases' }) | Should -Be @($case.Stages)
        $script:Applied -join '; ' | Should -Be ($case.Psf -join '; ')
        $manifest = Get-MsixManifest -Path $fixed
        @($manifest.SelectNodes("/*/*[local-name()='Extensions']/*[@Category='windows.installedLocationVirtualization']")).Count | Should -Be ([int]('InstalledLocationVirtualization' -in $case.Stages))
        @($manifest.SelectNodes("//*[contains(local-name(), 'WriteVirtualization')]")).Count | Should -Be 0
    }

    It 'has nothing left to do for a package that it fixed' {
        $fixed = Join-Path $script:Work 'again.msix'
        $null = Invoke-MsixAutoFixFromAnalysis -Report (Get-WriteReport -Files 'app.log', 'plugins\tool\tool.dll') -OutputPath $fixed -SkipSigning -Confirm:$false 6>$null
        $again = Get-MsixCompatibilityReport -PackagePath $fixed 6>$null
        @((Invoke-MsixAutoFixFromAnalysis -Report $again -DryRun 6>$null).Plan) | Should -BeNullOrEmpty
    }
}

Describe 'Invoke-MsixAutoFixFromAnalysis -VcRuntimeSourceFolder' -Tag 'AutoFix' {
    # PSF's fixups need the VC++ runtime too. It went into the package before
    # PSF did, or not at all when only PSF needed it.

    It '<Name>' -ForEach @(
        @{ Name = 'bundles it after PSF, for the app and PSF at once'; Findings = 'VcRuntime'; Fixups = 1; Expected = 'InjectPsf', 'BundleVcRuntimes' }
        @{ Name = 'bundles it for PSF alone';                          Findings = @();         Fixups = 1; Expected = 'InjectPsf', 'BundleVcRuntimes' }
        @{ Name = 'bundles it for the app alone';                      Findings = 'VcRuntime'; Fixups = 0; Expected = 'BundleVcRuntimes' }
        @{ Name = 'bundles it for the PSF of a plugin folder';         Findings = 'PluginDirectory'; Fixups = 0; Expected = 'PluginDirectory', 'BundleVcRuntimes'
           With = @{ LegacyPluginFix = $true } }
        @{ Name = 'bundles it for the PSF that sets JAVA_HOME';        Findings = 'BundledRuntime';  Fixups = 0; Expected = 'DeduplicateBundledRuntime', 'BundleVcRuntimes'
           With = @{ DeduplicateBundledRuntime = $true; RuntimeFrameworkName = 'Contoso.Java'; RuntimeFrameworkMinVersion = '1.0.0.0'; RuntimeFrameworkPublisher = 'CN=Contoso' } }
        @{ Name = 'does nothing when nothing needs it';                Findings = @();         Fixups = 0; Expected = $null }
    ) {
        if (-not $With) { $With = @{} }
        $java = [pscustomobject]@{ Kind = 'Java'; RuntimeRoot = 'App\jre'; CanAutoFix = $true; Blocker = $null }
        $report = [pscustomobject]@{
            PackagePath     = 'C:\nope.msix'
            Findings        = @($Findings | ForEach-Object { [pscustomobject]@{ Severity = 'Warning'; Category = $_; Symptom = 'x'; Recommendation = 'y'; Evidence = 'vcruntime140.dll'; AppId = $null; RuntimeEntries = $java } })
            SuggestedFixups = @(if ($Fixups) { New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*\.log' })
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun -VcRuntimeSourceFolder 'C:\redist' @With 6>$null
        @($r.Plan | ForEach-Object { $_.Stage }) | Should -Be @($Expected | Where-Object { $_ })
    }
}

Describe 'Invoke-MsixAutoFixFromAnalysis returns one object, and a package at -OutputPath' -Tag 'AutoFix' {

    BeforeAll {
        $script:In = Join-Path $TestDrive 'in.msix'
        Set-Content -LiteralPath $script:In -Value 'the package'
    }

    It 'with a stage whose command returns something' {
        Mock -ModuleName MSIX Add-MsixVcRuntimeBundle { [pscustomobject]@{ PackagePath = $PackagePath; Bundled = 'vcruntime140.dll' } }
        $report = [pscustomobject]@{ PackagePath = $script:In; SuggestedFixups = @(); Findings = @(
            [pscustomobject]@{ Severity = 'Warning'; Category = 'VcRuntime'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'vcruntime140.dll'; AppId = $null }) }
        $r = @(Invoke-MsixAutoFixFromAnalysis -Report $report -VcRuntimeSourceFolder 'C:\redist' -OutputPath (Join-Path $TestDrive 'one.msix') -SkipSigning -Confirm:$false 6>$null)
        $r.Count         | Should -Be 1
        $r[0].Plan.Stage | Should -Be 'BundleVcRuntimes'
        Should -Invoke -ModuleName MSIX Add-MsixVcRuntimeBundle -Times 1 -Exactly
    }

    It 'also Invoke-MsixAutoFix' {
        Mock -ModuleName MSIX Add-MsixVcRuntimeBundle { [pscustomobject]@{ PackagePath = $PackagePath; Bundled = 'vcruntime140.dll' } }
        Mock -ModuleName MSIX _MsixSignPackage { }
        $r = @(Invoke-MsixAutoFix -PackagePath $script:In -VcRuntimeSourceFolder 'C:\redist' -OutputPath (Join-Path $TestDrive 'two.msix') -Confirm:$false 6>$null)
        $r.Count     | Should -Be 1
        $r[0].Stages | Should -Be 'Recommended:BundleVcRuntimes'
    }

    It 'when there is nothing to fix' {
        # The next step looked for a file that nobody had written.
        $out = Join-Path $TestDrive 'nothing.msix'
        $report = [pscustomobject]@{ PackagePath = $script:In; Findings = @(); SuggestedFixups = @() }
        (Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath $out -SkipSigning -Confirm:$false 6>$null).PackagePath | Should -Be $out
        Get-Content -LiteralPath $out | Should -Be 'the package'

        $preview = Join-Path $TestDrive 'preview.msix'
        $null = Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath $preview -DryRun 6>$null
        $null = Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath $preview -SkipSigning -WhatIf 6>$null
        $preview | Should -Not -Exist
    }
}

Describe 'Invoke-MsixAutoFixFromAnalysis: StripLegacyShellRegistry stage' -Tag 'AutoFix' {

    It 'Remove-MsixShellRegistryArtifact is exported' {
        $cmd = Get-Command Remove-MsixShellRegistryArtifact -Module MSIX -ErrorAction SilentlyContinue
        $cmd | Should -Not -BeNullOrEmpty
    }

    It 'adds the StripLegacyShellRegistry stage after AddLegacyContextMenu' {
        $report = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings = @(
                [pscustomobject]@{
                    Severity = 'Error'
                    Category = 'ShellExt'
                    Symptom  = 'Legacy shellex handler in Registry.dat.'
                    Recommendation = ''
                    Evidence = ''
                    AppId    = $null
                    ShellEntries = @(
                        [pscustomobject]@{
                            Type        = 'ShellExt'
                            Target      = '*'
                            HandlerName = 'NppShell'
                            Clsid       = 'b298d29a-a6ed-11de-ba8c-a68e55d89593'
                            DllPath     = 'C:\anything'
                            VfsDllPath  = 'VFS\ProgramFilesX64\App\Shell.dll'
                        }
                    )
                }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun
        $addStage   = @($r.Plan | Where-Object Stage -eq 'AddLegacyContextMenu')      | Select-Object -First 1
        $stripStage = @($r.Plan | Where-Object Stage -eq 'StripLegacyShellRegistry') | Select-Object -First 1
        $addStage   | Should -Not -BeNullOrEmpty
        $stripStage | Should -Not -BeNullOrEmpty
        # Strip stage MUST come after the manifest declaration stage.
        $planNames = @($r.Plan.Stage)
        ($planNames.IndexOf('StripLegacyShellRegistry')) | Should -BeGreaterThan ($planNames.IndexOf('AddLegacyContextMenu'))
    }

    It 'omits the StripLegacyShellRegistry stage when there are no ShellExt findings' {
        $report = [pscustomobject]@{
            PackagePath = 'C:\nope.msix'
            Findings    = @(
                [pscustomobject]@{ Category = 'VcRuntime'; Severity = 'Warning'; Symptom = '.'; Recommendation = '.'; Evidence = '.'; AppId = $null }
            )
            SuggestedFixups = @()
        }
        $r = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun
        ($r.Plan | Where-Object Stage -eq 'StripLegacyShellRegistry' | Measure-Object).Count | Should -Be 0
    }
}
