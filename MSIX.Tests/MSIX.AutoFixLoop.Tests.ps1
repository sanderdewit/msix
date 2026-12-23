BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Invoke-MsixAutoFixLoop on a real package
# -----------------------------------------------------------------------------
# The loop hung as soon as one stage was planned: it wrote the plan with its
# script blocks to plan.json. It also never saw that nothing new was planned.
# =============================================================================

Describe 'Invoke-MsixAutoFixLoop' -Tag 'Integration' {

    BeforeAll {
        if ($script:HaveMakeAppx) {
            $script:Work = Join-Path -Path $TestDrive -ChildPath 'loop'
            $null = New-Item -ItemType Directory -Path $script:Work -Force
            $fx = New-MsixTestFixture -OutputPath (Join-Path $script:Work 'app.msix') -Files @(
                @{ Path = 'VFS\ProgramFilesX64\App\unins000.exe'; Bytes = [byte[]](0x4D, 0x5A) }
            )
            Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
            $script:App = $fx.PackagePath
        }
    }
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'applies the planned stages, writes a small plan.json and stops when nothing new is planned' {
        $out = Join-Path $script:Work 'fixed.msix'
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath $out -SkipSigning -Confirm:$false 6>$null
        try {
            $r.StopReason             | Should -Be 'NoNewFixes'
            $r.Passes.Count           | Should -Be 2
            $r.Passes[0].StageCount   | Should -BeGreaterThan 0
            $r.Passes[1].StopReason   | Should -Be 'NoNewFixes'

            $planFile = Join-Path $r.Passes[0].ArtifactPath 'plan.json'
            (Get-Item -LiteralPath $planFile).Length | Should -BeLessThan 10KB
            $plan = Get-Content -LiteralPath $planFile -Raw | ConvertFrom-Json
            $plan.Plan.Stage | Should -Contain 'RemoveUninstallers'
            @($plan.Plan)[0].PSObject.Properties.Name | Should -Be @('Stage', 'Reason')

            & (Get-Module MSIX) { param($p) _MsixGetPackagePayloadPath -PackagePath $p } $out | Should -Not -Contain 'VFS\ProgramFilesX64\App\unins000.exe'
        } finally {
            Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        }
    }

    It 'stops when a finding that stays plans the same stage again' {
        # A trace log that is read again every pass gives the same finding every pass.
        Mock -ModuleName MSIX Get-MsixCompatibilityReport {
            [pscustomobject]@{
                PackagePath     = $PackagePath
                Findings        = @([pscustomobject]@{ Severity = 'Info'; Category = 'ManifestFix:InstalledLocationVirtualization'; Symptom = 'x'; Recommendation = 'y'; Evidence = 'z'; AppId = $null })
                SuggestedFixups = @()
            }
        }
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath (Join-Path $script:Work 'same.msix') -MaxPasses 4 -SkipSigning -Confirm:$false 6>$null
        Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        $r.StopReason   | Should -Be 'NoNewFixes'
        $r.Passes.Count | Should -Be 2
    }

    It 'a denied write in a trace: the manifest setting, and no PSF in the next pass' {
        # The next pass reads the same trace, from before the setting.
        $log = Join-Path $script:Work 'trace.log'
        Set-Content -LiteralPath $log -Encoding UTF8 -Value '[00:00:01.234 8472:A1B] CreateFileW: C:\Program Files\WindowsApps\App_1.0.0.0_x64__abcdefghjkmnp\VFS\ProgramFilesX64\App\log.txt -> ACCESS_DENIED'
        Mock -ModuleName MSIX Add-MsixPsfV2 { }
        $out = Join-Path $script:Work 'traced.msix'
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath $out -TraceLogPath $log -SkipSigning -Confirm:$false 6>$null
        Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        Should -Invoke -ModuleName MSIX Add-MsixPsfV2 -Times 0 -Exactly
        $r.Passes.Count           | Should -Be 2
        $r.Passes[1].StageCount   | Should -Be 0
        (Get-MsixManifest -Path $out).OuterXml | Should -Match 'windows\.installedLocationVirtualization'
    }

    Context '-CaptureTrace' {
        # It traced the version of the app that was installed on the PC, not
        # the package it had just changed.

        BeforeAll {
            # Stands in for this PC. In the module itself: Pester can't mock the
            # Appx commands on a PC where PowerShell 7 can't load them.
            $script:Pc = @{ Installed = $null; Log = [Collections.Generic.List[string]]::new() }
            & (Get-Module MSIX) {
                param($pc)
                $script:TestPc = $pc
                function script:Get-AppxPackage { [CmdletBinding()] param($Name) if ($script:TestPc.Installed) { [pscustomobject]@{ Name = $Name; PackageFamilyName = $script:TestPc.Installed } } }
                function script:Add-AppxPackage { [CmdletBinding()] param($Path) $script:TestPc.Log.Add("install $(Split-Path -Leaf $Path)"); $script:TestPc.Installed = $script:TestPc.Family }
                function script:Remove-AppxPackage {
                    [CmdletBinding()] param([Parameter(ValueFromPipeline)] $Package)
                    process { if ($script:TestPc.Locked) { throw 'in use' }; $script:TestPc.Log.Add("remove $($Package.PackageFamilyName)"); $script:TestPc.Installed = $null }
                }
            } $script:Pc
        }
        BeforeEach {
            if (-not $script:HaveMakeAppx) { return }
            $script:Pc.Installed = $null; $script:Pc.Locked = $false; $script:Pc.Log.Clear(); $script:Pc.Pass = 0; $script:Pc.New = 0
            [xml]$m = Get-MsixManifest -Path $script:App
            $script:Pc.Family = "$($m.Package.Identity.Name)_$(Get-MsixPublisherId -Publisher $m.Package.Identity.Publisher)"
            Mock -ModuleName MSIX Get-MsixCompatibilityReport { [pscustomobject]@{ PackagePath = $PackagePath; Findings = @(); SuggestedFixups = @() } }
            Mock -ModuleName MSIX Invoke-MsixAutoFixFromAnalysis {     # something new in every pass
                if ($DryRun) { $script:Pc.Pass++ }
                [pscustomobject]@{ Plan = @([pscustomobject]@{ Stage = "Stage$($script:Pc.Pass)"; Reason = 'x' }) }
            }
            Mock -ModuleName MSIX _MsixSignPackage { $script:Pc.Log.Add("sign $(Split-Path -Leaf $PackagePath)") }
            Mock -ModuleName MSIX Invoke-MsixProcMonCapture {
                $script:Pc.Log.Add("trace $PackageFamilyName!$AppId")
                Set-Content -LiteralPath $OutputPml -Value 'x'
                $OutputPml
            }
            Mock -ModuleName MSIX Compare-MsixTrace {
                foreach ($file in $Baseline, $Candidate) { if (-not (Test-Path -LiteralPath $file)) { throw "No trace '$file'." } }
                $script:Pc.Log.Add("compare $($ProcessName -join ' ')")
                [pscustomobject]@{ Summary = [pscustomobject]@{ IntroducedCount = $script:Pc.New } }
            }
            function Invoke-Loop {
                param([int]$MaxPasses = 3, [string[]]$StopOn = @('NoNewFixes', 'NoRegressions'))
                $all = @(Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath (Join-Path $script:Work 'traced.msix') -StopOn $StopOn -CaptureTrace -MaxPasses $MaxPasses -Confirm:$false 6>&1)
                $result = $all | Where-Object { $_.PSObject.Properties['RunDirectory'] }
                Remove-Item -LiteralPath $result.RunDirectory -Recurse -Force
                [pscustomobject]@{ Result = $result; Text = ($all | Out-String -Width 4096) }
            }
        }

        It 'installs, traces and removes the changed package, and stops when a pass gives no new failures' {
            $r = Invoke-Loop
            $r.Result.StopReason | Should -Be 'NoRegressions'
            $app = $script:Pc.Family
            $script:Pc.Log | Should -Be @(
                'sign trace.msix', 'install trace.msix', "trace $app!App", "remove $app"
                'sign trace.msix', 'install trace.msix', "trace $app!App", "remove $app"
                'compare app.exe unins000.exe'      # the programs in the package: the trace has those of the whole PC
                'sign traced.msix')
        }

        It 'stops when there is nothing new to apply, also with only -StopOn NoRegressions' {
            # It installed and traced the same package again until -MaxPasses.
            Mock -ModuleName MSIX Invoke-MsixAutoFixFromAnalysis { [pscustomobject]@{ Plan = @([pscustomobject]@{ Stage = 'Same'; Reason = 'x' }) } }
            $script:Pc.New = 1
            $r = Invoke-Loop -MaxPasses 4 -StopOn NoRegressions
            $r.Result.StopReason   | Should -Be 'NoNewFixes'
            $r.Result.Passes.Count | Should -Be 2
            @($script:Pc.Log | Where-Object { $_ -like 'install*' }).Count | Should -Be 1
        }

        It 'leaves an app alone that is on the PC already' {
            $script:Pc.Installed = $script:Pc.Family
            $r = Invoke-Loop -MaxPasses 2
            $r.Text | Should -Match "\[Warning\] AutoFixLoop: trace capture failed on pass 1 - '$([regex]::Escape($script:Pc.Family))' is installed on this PC already"
            $script:Pc.Installed | Should -Be $script:Pc.Family
            $script:Pc.Log       | Should -Be 'sign traced.msix'
        }

        It 'removes the package when the trace fails, and compares only traces that exist' {
            Mock -ModuleName MSIX Invoke-MsixProcMonCapture {
                if ($script:Pc.Pass -eq 1) { throw 'no driver' }
                Set-Content -LiteralPath $OutputPml -Value 'x'
            }
            $r = Invoke-Loop
            $r.Text                                                  | Should -Match '\[Warning\] AutoFixLoop: trace capture failed on pass 1 - no driver'
            $r.Result.StopReason                                     | Should -Be 'NoRegressions'
            $r.Result.Passes.Count                                   | Should -Be 3
            @($script:Pc.Log | Where-Object { $_ -like 'install*' }).Count | Should -Be 3
            @($script:Pc.Log | Where-Object { $_ -like 'remove*' }).Count  | Should -Be 3
            @($script:Pc.Log | Where-Object { $_ -like 'compare*' }).Count | Should -Be 1
        }

        It 'does not take an app that did not run for a good package (the trace of pass <Empty>)' -ForEach @(
            @{ Empty = 1; Compared = 'pass-2 pass-3' }      # the first start is the slowest one
            @{ Empty = 2; Compared = 'pass-1 pass-3' }
        ) {
            # A trace without the app has no failures of its programs, and so no new ones.
            $script:Pc.Empty = "*\pass-$Empty\trace.pml"
            $script:Pc.Compare = & (Get-Module MSIX) { ${function:Compare-MsixTrace} }
            Mock -ModuleName MSIX _MsixLoadTraceFailureRows {
                if ($Path -notlike $script:Pc.Empty) { [pscustomobject]@{ Function = 'CreateFile'; Path = 'C:\Program Files\WindowsApps\App\x.dll'; Result = 'NAME NOT FOUND' } }
            }
            Mock -ModuleName MSIX Compare-MsixTrace {
                $script:Pc.Log.Add("compare $(@($Baseline, $Candidate | ForEach-Object { Split-Path -Leaf (Split-Path -Parent $_) }) -join ' ')")
                & $script:Pc.Compare -Baseline $Baseline -Candidate $Candidate -ProcessName $ProcessName
            }
            $r = Invoke-Loop -MaxPasses 5
            $r.Text                         | Should -Match "\[Warning\] AutoFixLoop: no comparison in pass 2, because the app did not run during \S+\\pass-$Empty\\trace\.pml\. "
            $r.Result.Passes[1].TraceDelta  | Should -BeNullOrEmpty
            $r.Result.Passes[1].StopReason  | Should -BeNullOrEmpty
            $r.Result.StopReason            | Should -Be 'NoRegressions'
            $r.Result.Passes.Count          | Should -Be 3
            $r.Result.Passes[2].TraceDelta.PersistedRowCount               | Should -Be 1
            @($script:Pc.Log | Where-Object { $_ -like 'compare*' })[-1] | Should -Be "compare $Compared"
        }

        It 'says so when the package can''t be removed again' {
            $script:Pc.Locked = $true
            (Invoke-Loop -MaxPasses 1).Text | Should -Match "\[Warning\] '$([regex]::Escape($script:Pc.Family))' of this pass is still installed on this PC. Remove it: in use"
        }

        It 'refuses -SkipSigning, and warns without -StopOn NoRegressions' {
            { Invoke-MsixAutoFixLoop -PackagePath $script:App -StopOn NoRegressions -CaptureTrace -SkipSigning } | Should -Throw '*leave out -SkipSigning*'
            $r = @(Invoke-MsixAutoFixLoop -PackagePath $script:App -CaptureTrace -DryRun 6>&1)
            Remove-Item -LiteralPath ($r | Where-Object { $_.PSObject.Properties['RunDirectory'] }).RunDirectory -Recurse -Force
            $r | Out-String -Width 4096 | Should -Match '\[Warning\] -CaptureTrace does nothing without -StopOn NoRegressions'
        }
    }

    It '<Label> with -OutputPath shows the plan and changes nothing' -ForEach @(
        @{ Label = '-DryRun'; Preview = @{ DryRun = $true } }
        @{ Label = '-WhatIf'; Preview = @{ WhatIf = $true } }
    ) {
        $out = Join-Path $script:Work "preview$Label.msix"
        $before = (Get-FileHash -LiteralPath $script:App).Hash
        $r = Invoke-MsixAutoFixLoop -PackagePath $script:App -OutputPath $out @Preview 6>$null
        try {
            $r.Passes.Count           | Should -Be 1
            $r.Passes[0].StageCount   | Should -BeGreaterThan 0
            $r.SignedOk               | Should -BeFalse
            Join-Path $r.Passes[0].ArtifactPath 'plan.json' | Should -Exist
        } finally {
            Remove-Item -LiteralPath $r.RunDirectory -Recurse -Force
        }
        $out | Should -Not -Exist
        (Get-FileHash -LiteralPath $script:App).Hash | Should -Be $before
    }
}
