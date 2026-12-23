BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')

    # One text for the same content, also when its keys have another order.
    function Get-Text { param($Value) & (Get-Module MSIX) { param($v) _MsixGetNodeText -Value (_MsixConvertToNode -Value $v) } $Value }

    # Build a minimal .msix fixture so New-MsixRemediationPlan can fingerprint it.
    $script:FixtureDir = Join-Path -Path $env:TEMP -ChildPath "msix-remedplan-test-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    New-Item -ItemType Directory -Path $script:FixtureDir -Force | Out-Null

    $manifestXml = @'
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="TestPlan" Version="1.0.0.0"
            Publisher="CN=Test" ProcessorArchitecture="x64" />
  <Properties><DisplayName>TestPlan</DisplayName><PublisherDisplayName>Test</PublisherDisplayName><Logo>Assets\logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22000.0"/></Dependencies>
  <Applications>
    <Application Id="App" Executable="App\app.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="TestPlan" Description="Test" BackgroundColor="transparent"
                          Square150x150Logo="Assets\logo.png" Square44x44Logo="Assets\logo.png"/>
    </Application>
  </Applications>
</Package>
'@
    $manifestXml | Out-File -FilePath (Join-Path -Path $script:FixtureDir -ChildPath 'AppxManifest.xml') -Encoding utf8

    $script:PlanYamlPath = Join-Path -Path $env:TEMP -ChildPath "msix-remedplan-test-$([guid]::NewGuid().ToString('N').Substring(0,8)).yaml"
}

AfterAll {
    Remove-Item -LiteralPath $script:FixtureDir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $script:PlanYamlPath -Force -ErrorAction SilentlyContinue
    Remove-Module MSIX -ErrorAction SilentlyContinue
}

Describe 'Remediation plan round-trip' -Tag 'RemediationPlan' {

    Context 'Exports' {
        It 'All four cmdlets are exported' {
            foreach ($cmd in 'New-MsixRemediationPlan','Export-MsixRemediationPlan',
                             'Import-MsixRemediationPlan','Test-MsixRemediationPlan',
                             'Invoke-MsixRemediationPlan') {
                Get-Command -Name $cmd -Module MSIX | Should -Not -BeNullOrEmpty
            }
        }
    }

    Context 'New-MsixRemediationPlan' {
        It 'Returns a MsixRemediationPlan object' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            $plan.PSObject.TypeNames | Should -Contain 'MsixRemediationPlan'
        }

        It 'Captures the identity fingerprint' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            $plan.packageFingerprint.identityName | Should -Be 'TestPlan'
            $plan.packageFingerprint.publisher    | Should -Be 'CN=Test'
        }

        It 'Records generatedBy with module version' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            $plan.generatedBy | Should -Match 'MSIX\.PowerShell'
        }

        It 'Stores applied fixes with cmdlet and args keys' {
            $fixes = @(
                @{ Cmdlet = 'Set-MsixFileSystemWriteVirtualization'; Args = @{} }
            )
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir -AppliedFixes $fixes
            $plan.appliedFixes.Count | Should -Be 1
            $plan.appliedFixes[0].cmdlet | Should -Be 'Set-MsixFileSystemWriteVirtualization'
        }
    }

    Context 'Export-MsixRemediationPlan' {
        It 'Writes a YAML file that starts with the remediation: root key' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            Export-MsixRemediationPlan -Plan $plan -Path $script:PlanYamlPath
            Test-Path -LiteralPath $script:PlanYamlPath | Should -BeTrue
            $content = Get-Content -LiteralPath $script:PlanYamlPath -Raw
            $content | Should -Match 'remediation:'
        }

        It 'Includes the identity name in the YAML output' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            Export-MsixRemediationPlan -Plan $plan -Path $script:PlanYamlPath
            $content = Get-Content -LiteralPath $script:PlanYamlPath -Raw
            $content | Should -Match 'TestPlan'
        }
    }

    Context 'Import-MsixRemediationPlan (round-trip)' {
        BeforeAll {
            $fixes = @(
                @{ Cmdlet = 'Set-MsixFileSystemWriteVirtualization'; Args = @{} }
                @{ Cmdlet = 'Set-MsixRegistryWriteVirtualization';   Args = @{} }
            )
            $script:OrigPlan = New-MsixRemediationPlan -PackagePath $script:FixtureDir -AppliedFixes $fixes
            Export-MsixRemediationPlan -Plan $script:OrigPlan -Path $script:PlanYamlPath
            $script:Reimported = Import-MsixRemediationPlan -Path $script:PlanYamlPath
        }

        It 'Round-trip produces a MsixRemediationPlan object' {
            $script:Reimported.PSObject.TypeNames | Should -Contain 'MsixRemediationPlan'
        }

        It 'Round-trip preserves identityName' {
            $script:Reimported.packageFingerprint.identityName |
                Should -Be $script:OrigPlan.packageFingerprint.identityName
        }

        It 'Round-trip preserves publisher' {
            $script:Reimported.packageFingerprint.publisher |
                Should -Be $script:OrigPlan.packageFingerprint.publisher
        }

        It 'Round-trip preserves the number of applied fixes' {
            @($script:Reimported.appliedFixes).Count |
                Should -Be @($script:OrigPlan.appliedFixes).Count
        }

        It 'Round-trip preserves fix cmdlet names' {
            $orig   = @($script:OrigPlan.appliedFixes   | ForEach-Object { if ($_ -is [hashtable]) { $_['cmdlet'] } else { $_.cmdlet } }) | Sort-Object
            $reimp  = @($script:Reimported.appliedFixes | ForEach-Object { if ($_ -is [hashtable]) { $_['cmdlet'] } else { $_.cmdlet } }) | Sort-Object
            $orig | Should -Be $reimp
        }
    }

    Context 'Import-MsixRemediationPlan validation' {
        It 'Throws when the file is missing the remediation: root key' {
            $bad = Join-Path -Path $env:TEMP -ChildPath 'bad-plan.yaml'
            'version: 1' | Out-File -FilePath $bad -Encoding utf8
            try {
                { Import-MsixRemediationPlan -Path $bad } | Should -Throw
            } finally {
                Remove-Item -LiteralPath $bad -ErrorAction SilentlyContinue
            }
        }

        It 'Throws when a fix cmdlet is not from the MSIX module' {
            $rogue = Join-Path -Path $env:TEMP -ChildPath 'rogue-plan.yaml'
            @"
remediation:
  version: 1
  generatedAt: 2026-05-23T00:00:00Z
  generatedBy: MSIX.PowerShell 0.70.4
  packageFingerprint:
    identityName: TestPlan
    publisher: CN=Test
    sha256: null
  findings: []
  appliedFixes:
    - cmdlet: Remove-Item
      args: {}
  approval:
    requiredBy: null
    notes: null
"@ | Out-File -FilePath $rogue -Encoding utf8
            try {
                { Import-MsixRemediationPlan -Path $rogue } | Should -Throw
            } finally {
                Remove-Item -LiteralPath $rogue -ErrorAction SilentlyContinue
            }
        }
    }

    Context 'The file says exactly what the plan says' {

        BeforeAll {
            $script:File = Join-Path $TestDrive 'plan.yaml'
            # A plan with these arguments, written to a file and read back.
            function Get-ReadBack {
                param([hashtable]$Arguments, [object[]]$Findings = @())
                $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir -Findings $Findings -AppliedFixes @{ Cmdlet = 'Add-MsixPsfV2'; Args = $Arguments }
                Export-MsixRemediationPlan -Plan $plan -Path $script:File 6>$null
                Import-MsixRemediationPlan -Path $script:File
            }
        }

        It 'keeps <What>' -ForEach @(
            @{ What = 'nested lists and tables'; Value = @{ Fixups = @(
                @{ dll = 'FileRedirectionFixup.dll'; config = @{ redirectedPaths = @{ packageRelative = @(
                    @{ base = 'logs'; patterns = @('.*\.log', '^[a-z]+: \d') }, @{ base = ''; patterns = @('.*') }) } } }
                @{ dll = 'TraceFixup.dll'; config = @{ traceMethod = 'eventlog' } }) } }
            @{ What = 'text that looks like something else'; Value = @{ a = '1.0'; b = '007'; c = 'no'; d = 'null'; e = '~'; f = ''; g = ' x '; h = '- x'; i = '# x'
                                                                       j = "it's"; k = '"q"'; l = 'a: b'; m = '{x}'; n = '[y]'; o = '2026-12-22'; p = 'C:\new\table'; q = '|'; r = '1.2.3.4' } }
            @{ What = 'text with line breaks'; Value = @{ a = "one`r`ntwo`n`tthree \n `"four`"" } }
            @{ What = 'numbers and switches'; Value = @{ a = 5; b = -3; c = 1.5; d = $true; e = $false; f = 20261222163000 } }
            @{ What = 'empty values'; Value = @{ a = $null; b = @(); c = @{}; d = @(@{}, @(), $null, 'x') } }
            @{ What = 'lists of lists, and names with special characters'; Value = @{ a = @(@('x', 'y'), @(@{ 'b: c' = 1; '#d' = @(2) })); '1' = 'x'; 'Program Files (x86)' = 'y' } }
        ) {
            $plan = Get-ReadBack -Arguments $Value
            Get-Text $plan.appliedFixes[0].args | Should -BeExactly (Get-Text $Value)
        }

        It 'keeps the time, and findings with a line break' {
            $plan = Get-ReadBack -Arguments @{} -Findings ([pscustomobject]@{ Category = 'Trace'; Confidence = 0.75; Symptom = "ACCESS_DENIED`nappliedFixes: []" })
            $plan.generatedAt               | Should -Match '^\d{4}-\d\d-\d\dT'
            $plan.findings[0]['confidence'] | Should -Be 0.75
            $plan.findings[0]['symptom']    | Should -BeExactly "ACCESS_DENIED`nappliedFixes: []"
            @($plan.appliedFixes).Count     | Should -Be 1
        }

        It 'reads what a reviewer types' {
            $null = Get-ReadBack -Arguments @{ PsfSourcePath = 'psf' }
            $text = [IO.File]::ReadAllText($script:File)
            $text = $text.Replace('requiredBy: null', 'requiredBy: "CAB \"west\""').Replace('notes: null', "notes: |`n      Approved: yes`n`n      # 42`n")
            $text = $text.Replace("      args:`n", "      # the arguments`n`n      args:`n        Fixups:`n        - dll: x.dll`n          config: {}`n        - dll: y.dll`n")
            [IO.File]::WriteAllText($script:File, $text)
            $plan = Import-MsixRemediationPlan -Path $script:File
            $plan.approval.requiredBy | Should -BeExactly 'CAB "west"'
            $plan.approval.notes      | Should -BeExactly "Approved: yes`n`n# 42"
            $arguments = $plan.appliedFixes[0].args
            @($arguments.Fixups | ForEach-Object { $_['dll'] }) | Should -Be @('x.dll', 'y.dll')
            $arguments.PsfSourcePath  | Should -Be 'psf'
        }

        It 'refuses <What>' -ForEach @(
            @{ What = 'arguments without their indentation (versions before 0.75.7)'; Old = "      args:`n        PsfSourcePath: psf"; New = "      args:`n      PsfSourcePath: psf"; Message = '*export such a plan again*' }
            @{ What = 'a line that is indented too far';  Old = '        PsfSourcePath: psf'; New = "        PsfSourcePath: psf`n          Other: x"; Message = '*not where it can belong*' }
            @{ What = 'a line that is no key: value';     Old = '        PsfSourcePath: psf'; New = "        PsfSourcePath: psf`n        more text"; Message = "*not a 'key: value' pair*" }
            @{ What = 'an argument given twice';          Old = '        PsfSourcePath: psf'; New = "        PsfSourcePath: psf`n        PsfSourcePath: other"; Message = '*repeats the key*' }
            @{ What = 'arguments that are no table';      Old = "      args:`n        PsfSourcePath: psf"; New = '      args: all'; Message = "*may only have 'cmdlet' and 'args'*" }
        ) {
            $null = Get-ReadBack -Arguments @{ PsfSourcePath = 'psf' }
            $text = [IO.File]::ReadAllText($script:File)
            $text.Contains($Old) | Should -BeTrue
            [IO.File]::WriteAllText($script:File, $text.Replace($Old, $New))
            { Import-MsixRemediationPlan -Path $script:File } | Should -Throw $Message
        }
    }

    Context 'Invoke-MsixRemediationPlan' {

        BeforeAll {
            $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
            if ($script:HaveMakeAppx) {
                $script:Package = (New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'app.msix') -Executable 'App\app.exe' -Files @{ Path = 'App\unins000.exe'; Bytes = [byte[]](0x4D, 0x5A) }).PackagePath
            }
        }
        BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

        It 'runs an exported and imported plan on a package' {
            $file = Join-Path $TestDrive 'run.yaml'
            $out  = Join-Path $TestDrive 'out.msix'
            $hash = (Get-FileHash -LiteralPath $script:Package).Hash
            Export-MsixRemediationPlan -Path $file -Plan (New-MsixRemediationPlan -PackagePath $script:Package -AppliedFixes @(
                @{ Cmdlet = 'Add-MsixCapability'; Args = @{ Names = @('internetClient', 'allowElevation') } }
                @{ Cmdlet = 'Remove-MsixUninstallerArtifact'; Args = @{} }
                @{ Cmdlet = 'Add-MsixFirewallRule'; Args = @{ AppId = 'App'; Executable = 'App\app.exe'; Direction = 'in'; Protocol = 'TCP'; LocalPort = '80' } })) 6>$null

            Invoke-MsixRemediationPlan -Plan (Import-MsixRemediationPlan -Path $file) -PackagePath $script:Package -OutputPath $out -SkipSigning -Confirm:$false 6>$null

            [xml]$m = Get-MsixManifest -Path $out
            @($m.SelectNodes("//*[local-name()='Capability']/@Name") | ForEach-Object Value) | Should -Contain 'allowElevation'
            @($m.SelectNodes("//*[local-name()='Capability']/@Name") | ForEach-Object Value) | Should -Contain 'internetClient'
            $m.SelectSingleNode("//*[local-name()='Rule']").GetAttribute('LocalPortMax') | Should -Be '80'
            & (Get-Module MSIX) { param($p) _MsixGetPackagePayloadPath -PackagePath $p } $out | Should -Not -Contain 'App\unins000.exe'
            (Get-FileHash -LiteralPath $script:Package).Hash | Should -Be $hash -Because '-OutputPath was given'
        }

        It 'does the same as AutoFix, from AutoFix''s plan' {
            # Its stages were script blocks: a plan had no commands to approve or repeat.
            $dir = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'auto')
            $package = (New-MsixTestFixture -OutputPath (Join-Path $dir 'in.msix') -Executable 'App\app.exe' -Files @(
                @{ Path = 'App\unins000.exe';           Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = 'App\server.dll';             Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = 'App\service.exe';            Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = 'VFS\Fonts\My Font.ttf';      Bytes = [byte[]](0, 1, 0, 0) }
                @{ Path = 'VFS\Common Desktop\App.lnk'; Bytes = [byte[]](1, 2) })).PackagePath
            $psf = New-Item -ItemType Directory -Path (Join-Path $dir 'psf')
            foreach ($name in 'PsfLauncher64.exe', 'PsfRuntime64.dll', 'PsfRunDll64.exe', 'FileRedirectionFixup64.dll') { Set-Content -LiteralPath (Join-Path $psf $name) -Value $name }

            $finding = { param($category, $evidence, $more = @{}) [pscustomobject](@{ Severity = 'Warning'; Category = $category; Symptom = 'x'; Recommendation = 'y'; Evidence = $evidence; AppId = 'App' } + $more) }
            $redirect = New-MsixPsfFileRedirectionConfig -Base 'App/logs' -Patterns '.*\.log', '^[a-z]+: \d'
            $report = [pscustomobject]@{ PackagePath = $package; SuggestedFixups = @($redirect); Findings = @(
                & $finding 'UninstallerArtifact' 'App\unins000.exe'
                & $finding 'DesktopShortcuts' 'VFS\Common Desktop\App.lnk'
                & $finding 'ManifestFix:SharedFonts' 'VFS\Fonts\My Font.ttf'
                & $finding 'CapabilityHints' 'internetClient, webcam'
                & $finding 'AppExecutionAlias' 'app.exe'
                & $finding 'ComServer' '' @{ ComEntries = @([pscustomobject]@{ Clsid = '{44445555-6666-7777-8888-000000000001}'; ServerType = 'InProc'; VfsDllPath = 'App\server.dll'; ThreadingModel = 'Apartment' }) }
                & $finding 'ManifestFix:PackagedService' '' @{ ServiceEntries = @([pscustomobject]@{ Name = 'My Service'; Executable = 'App\service.exe'; VfsExecutable = 'App\service.exe'; StartupType = 'auto'; StartAccount = 'localService'; Dependencies = @('RpcSs'); CanAutoFix = $true }) }) }
            $fixed    = Join-Path $dir 'fixed.msix'
            $replayed = Join-Path $dir 'replayed.msix'
            $file     = Join-Path $dir 'plan.yaml'
            # PSF from the folder above instead of the tools folder.
            & (Get-Module MSIX) { param($folder) $script:PSDefaultParameterValues = @{ 'Add-MsixPsfV2:PsfSourcePath' = $folder } } $psf.FullName
            try {
                $preview = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun 6>$null
                Export-MsixRemediationPlan -Path $file -Plan (New-MsixRemediationPlan -PackagePath $package -Findings $report.Findings -AppliedFixes $preview.Plan) 6>$null
                $done = Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath $fixed -SkipSigning -Confirm:$false 6>$null
                Invoke-MsixRemediationPlan -Plan (Import-MsixRemediationPlan -Path $file) -PackagePath $package -OutputPath $replayed -SkipSigning -Confirm:$false 6>$null
            } finally { & (Get-Module MSIX) { $script:PSDefaultParameterValues = @{} } }

            $diff = Compare-MsixPackage -LeftPath $fixed -RightPath $replayed -ExcludePathPattern '\\AppxBlockMap', '\\config\.json$'
            $diff.FileChanges | Should -BeNullOrEmpty
            $diff.HasChanges  | Should -BeFalse
            Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
            $config = foreach ($path in $fixed, $replayed) {
                $zip = [IO.Compression.ZipFile]::OpenRead($path)
                try {
                    $reader = New-Object IO.StreamReader ($zip.GetEntry('App/config.json').Open())
                    Get-Text ($reader.ReadToEnd() | ConvertFrom-Json)
                    $reader.Dispose()
                } finally { $zip.Dispose() }
            }
            $config[1] | Should -BeExactly $config[0]
            $config[0] | Should -Match 'FileRedirectionFixup\.dll'
            @($preview.Plan | ForEach-Object { $_.Stage }) | Should -Be @($done.Plan | ForEach-Object { $_.Stage })
            $done.Plan.Count | Should -Be 8
            # And it did change something: this comparison is not of two copies.
            (Compare-MsixPackage -LeftPath $package -RightPath $replayed).FileChanges.Path | Should -Contain 'App\PsfLauncher64.exe'
        }

        It 'keeps the setting that lets the app write in its own folder' {
            $file = Join-Path $TestDrive 'writes.yaml'
            $out  = Join-Path $TestDrive 'writes.msix'
            $report = [pscustomobject]@{ PackagePath = $script:Package; SuggestedFixups = @(); Findings = @(
                [pscustomobject]@{ Severity = 'Info'; Category = 'ManifestFix:InstalledLocationVirtualization'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'App\app.log'; AppId = $null }) }
            $auto = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun 6>$null
            Export-MsixRemediationPlan -Path $file -Plan (New-MsixRemediationPlan -PackagePath $script:Package -AppliedFixes $auto.Plan) 6>$null
            Invoke-MsixRemediationPlan -Plan (Import-MsixRemediationPlan -Path $file) -PackagePath $script:Package -OutputPath $out -SkipSigning -Confirm:$false 6>$null
            (Get-MsixManifest -Path $out).OuterXml | Should -Match 'windows\.installedLocationVirtualization'
        }

        It 'leaves out the AutoFix stage that no command can repeat, and says so' {
            $plan = @{ Stage = 'RemoveUninstallers'; Steps = @(@{ Cmdlet = 'Remove-MsixUninstallerArtifact'; Args = @{} }) },
                    @{ Stage = 'DeduplicateBundledRuntime'; Steps = @(
                        @{ Cmdlet = '_MsixRemoveBundledRuntime'; Args = @{ RuntimeRoot = 'jre' } }, @{ Cmdlet = 'Add-MsixRuntimeDependency'; Args = @{} }) }
            $all = @(New-MsixRemediationPlan -PackagePath $script:FixtureDir -AppliedFixes ($plan | ForEach-Object { [pscustomobject]$_ }) 6>&1)
            ($all | Out-String -Width 4096) | Should -Match "\[Warning\] The remediation plan does not contain AutoFix's stage 'DeduplicateBundledRuntime'"
            # As a whole: its second half alone would connect an app to a runtime that it still has itself.
            @($all | Where-Object { $_.appliedFixes } | ForEach-Object { $_.appliedFixes.cmdlet }) | Should -Be 'Remove-MsixUninstallerArtifact'
        }

        It 'signs once at the end, also without -Pfx' {
            Mock -ModuleName MSIX Invoke-MsixSigning { }
            $out  = Join-Path $TestDrive 'signed.msix'
            $plan = New-MsixRemediationPlan -PackagePath $script:Package -AppliedFixes @(
                @{ Cmdlet = 'Add-MsixCapability'; Args = @{ Names = 'internetClient' } }, @{ Cmdlet = 'Remove-MsixUninstallerArtifact' })
            Invoke-MsixRemediationPlan -Plan $plan -PackagePath $script:Package -OutputPath $out -Confirm:$false 6>$null
            Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly -ParameterFilter { $PackagePath -eq $out -and -not $PSBoundParameters.ContainsKey('Pfx') }
        }

        It 'refuses a step that starts a program' {
            $marker = Join-Path $TestDrive 'marker.txt'
            $plan = New-MsixRemediationPlan -PackagePath $script:Package -AppliedFixes @{ Cmdlet = 'Invoke-MsixProcess'; Args = @{ FilePath = 'cmd.exe'; ArgumentList = @('/c', "echo x>`"$marker`"") } }
            { Invoke-MsixRemediationPlan -Plan $plan -PackagePath $script:Package -SkipSigning } | Should -Throw '*does not change a package*'

            Export-MsixRemediationPlan -Plan $plan -Path (Join-Path $TestDrive 'bad.yaml') 6>$null
            { Import-MsixRemediationPlan -Path (Join-Path $TestDrive 'bad.yaml') } | Should -Throw '*does not change a package*'
            $marker | Should -Not -Exist
        }

        It 'refuses a step that sets another output file, before any step runs' {
            $hash = (Get-FileHash -LiteralPath $script:Package).Hash
            $plan = New-MsixRemediationPlan -PackagePath $script:Package -AppliedFixes @(
                @{ Cmdlet = 'Remove-MsixUninstallerArtifact' }, @{ Cmdlet = 'Add-MsixCapability'; Args = @{ Names = 'internetClient'; OutputPath = 'C:\other.msix' } })
            { Invoke-MsixRemediationPlan -Plan $plan -PackagePath $script:Package -SkipSigning } | Should -Throw 'appliedFixes?1?*sets -OutputPath*'
            (Get-FileHash -LiteralPath $script:Package).Hash | Should -Be $hash
        }
    }

    Context 'Test-MsixRemediationPlan' {
        It 'Returns IsValid=$true when identity matches' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            $result = Test-MsixRemediationPlan -Plan $plan -PackagePath $script:FixtureDir
            $result.IsValid | Should -BeTrue
            $result.Errors  | Should -BeNullOrEmpty
        }

        It 'Returns IsValid=$false when identityName does not match' {
            $plan = New-MsixRemediationPlan -PackagePath $script:FixtureDir
            # Tamper with the fingerprint
            $plan.packageFingerprint.identityName = 'OtherApp'
            $result = Test-MsixRemediationPlan -Plan $plan -PackagePath $script:FixtureDir
            $result.IsValid | Should -BeFalse
            $result.Errors  | Should -Not -BeNullOrEmpty
        }
    }
}
