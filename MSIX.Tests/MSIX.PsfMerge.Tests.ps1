# A package that already has PSF: adding to it, previewing, removing it again.

BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixPsfTestPackage.ps1')
}

AfterAll { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Add-MsixPsfV2 on a package that already has PSF' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'recognises a launcher in the package root' {
        # The launcher check wanted a slash before PsfLauncher, so the second run
        # wrote a config in which the launcher starts itself.
        $p = New-TestPackage -Name 'root' -App @{ Id = 'A'; Exe = 'app.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        Add-TestPsf -Path $p -Fixups (New-MsixPsfTraceConfig)
        $r = Read-TestPackage -Path $p
        $r.Exe['A'] | Should -Be 'PsfLauncher64.exe'
        $r.Config.applications[0].executable | Should -Be 'app.exe'
        @($r.Config.processes).Count | Should -Be 1
        $r.Config.processes[0].executable | Should -Be 'app'
        @($r.Config.processes[0].fixups.dll) | Should -Be 'FileRedirectionFixup.dll', 'TraceFixup.dll'
    }

    It 'adds arguments, a working directory and a start script to the existing entry' {
        $script = Join-Path -Path $script:Dir -ChildPath 'later.ps1'
        Set-Content -LiteralPath $script -Value 'exit 0'
        $p = New-TestPackage -Name 'options' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'B'; Exe = 'App\b.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        Add-TestPsf -Path $p -With @{
            AppOptions      = (New-MsixPsfArgument -AppId 'B' -Arguments '/foo' -WorkingDirectory 'App'),
                              (New-MsixPsfStartScriptConfig -AppId 'A' -ScriptPath 'later.ps1')
            AdditionalFiles = $script
        }
        $r = Read-TestPackage -Path $p
        $a, $b = $r.Config.applications
        $a.startScript.scriptPath | Should -Be 'App\later.ps1'
        $a.PSObject.Properties.Name | Should -Not -Contain 'arguments'
        $b.arguments        | Should -Be '/foo'
        $b.workingDirectory | Should -Be 'App'
        $r.Files | Should -Contain 'App\later.ps1'
        $r.Files | Should -Contain 'App\StartingScriptWrapper.ps1'
        @($r.Config.processes[0].fixups).Count | Should -Be 1
    }

    It 'writes a launcher setting that has no parameter of its own' {
        # Without scriptExecutionMode a start script does not run on a PC with
        # the default execution policy, and the option was dropped silently.
        $p = New-TestPackage -Name 'mode' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'B'; Exe = 'App\b.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect) -With @{
            AppOptions = (New-MsixPsfArgument -AppId 'A' -Arguments '/x'), @{ id = 'A'; scriptExecutionMode = '-ExecutionPolicy RemoteSigned' }
        }
        Add-TestPsf -Path $p -With @{ AppOptions = @{ id = 'B'; scriptExecutionMode = '-ExecutionPolicy Bypass'; startScript = $null } }
        $a, $b = (Read-TestPackage -Path $p).Config.applications
        $a.PSObject.Properties.Name | Should -Be 'id', 'executable', 'arguments', 'scriptExecutionMode'
        $a.scriptExecutionMode      | Should -Be '-ExecutionPolicy RemoteSigned'
        # PSF does not start an app with "startScript": null.
        $b.PSObject.Properties.Name | Should -Be 'id', 'executable', 'scriptExecutionMode'
        $b.scriptExecutionMode      | Should -Be '-ExecutionPolicy Bypass'
    }

    It 'merges the settings of a fixup that is already there' {
        $p = New-TestPackage -Name 'settings' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect 'logs' '.*\.log')
        Add-TestPsf -Path $p -Fixups (& $script:Redirect 'data' '.*\.db')
        $r = Read-TestPackage -Path $p
        @($r.Config.processes[0].fixups).Count | Should -Be 1
        @($r.Config.processes[0].fixups[0].config.redirectedPaths.packageRelative.base) | Should -Be 'logs', 'data'
    }

    It 'changes nothing in the config when the same call runs again' {
        $p = New-TestPackage -Name 'again' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        $call = @{ AppOptions = (New-MsixPsfArgument -AppId 'A' -Arguments '/x') }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect) -With $call
        $before = Read-TestPackage -Path $p
        Add-TestPsf -Path $p -Fixups (& $script:Redirect) -With $call
        $after = Read-TestPackage -Path $p
        $after.Text['App\config.json'] | Should -BeExactly $before.Text['App\config.json']
        $after.Files | Should -Be $before.Files
    }

    It 'refuses a launcher that no config.json explains' {
        $p = New-TestPackage -Name 'orphan' -App @{ Id = 'A'; Exe = 'App\PsfLauncher64.exe' }
        { Add-TestPsf -Path $p -Fixups (& $script:Redirect) } | Should -Throw '*says which program that launcher runs*'
    }
}

Describe 'PSF changes with -WhatIf' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It '<Case> leaves the package and TEMP as they were' -TestCases @(
        @{ Case = 'Add-MsixPsfV2 on a package without PSF'; WithPsf = $false; Call = { param($p) Add-TestPsf -Path $p -Fixups (& $script:Redirect) -With @{ WhatIf = $true } } }
        @{ Case = 'Add-MsixPsfV2 on a package with PSF';    WithPsf = $true;  Call = { param($p) Add-TestPsf -Path $p -Fixups (New-MsixPsfTraceConfig) -With @{ WhatIf = $true } } }
        @{ Case = 'Remove-MsixPsf';                         WithPsf = $true;  Call = { param($p) Remove-MsixPsf -PackagePath $p -SkipSigning -WhatIf } }
    ) {
        $p = New-TestPackage -Name 'whatif' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        if ($WithPsf) { Add-TestPsf -Path $p -Fixups (& $script:Redirect) }
        $hash = (Get-FileHash -LiteralPath $p).Hash
        $temp = Join-Path -Path $script:Dir -ChildPath "temp-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        $null = New-Item -ItemType Directory -Path $temp
        $old = $env:TEMP, $env:TMP
        try {
            $env:TEMP = $env:TMP = $temp
            { & $Call $p } | Should -Not -Throw
        } finally { $env:TEMP, $env:TMP = $old }
        @(Get-ChildItem -LiteralPath $temp -Force).Count | Should -Be 0
        (Get-FileHash -LiteralPath $p).Hash | Should -Be $hash
    }
}

Describe 'Remove-MsixPsf and Add-MsixSplashScreen next to a config.json of the app' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    BeforeAll {
        # 'Aaa' sorts before the PSF config, wherever that is.
        $script:OwnFile = @{ Path = 'Aaa\config.json'; Content = '{"applications":"none","own":true}' }
    }

    It 'restores every application and keeps the app''s own file' {
        $p = New-TestPackage -Name 'remove' -App @{ Id = 'A'; Exe = 'App\a.exe' }, @{ Id = 'B'; Exe = 'Tools\b.exe' } -File $script:OwnFile
        $before = Read-TestPackage -Path $p
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        Remove-MsixPsf -PackagePath $p -SkipSigning
        $r = Read-TestPackage -Path $p
        @($r.Exe.Values) | Should -Be 'App\a.exe', 'Tools\b.exe'
        @($r.Files | Sort-Object) | Should -Be @($before.Files | Sort-Object)
        $r.Text['Aaa\config.json'] | Should -Be $script:OwnFile.Content
    }

    It 'removes nothing when one application cannot be restored' {
        $p = New-TestPackage -Name 'stuck' -App @{ Id = 'A'; Exe = 'App\PsfLauncher64.exe' }, @{ Id = 'B'; Exe = 'App\PsfLauncher32.exe' } -File @(
            @{ Path = 'App\a.exe'; Bytes = (New-TestExe) },
            @{ Path = 'App\config.json'; Content = '{"applications":[{"id":"A","executable":"App/a.exe"}],"processes":[{"executable":"a"}]}' })
        $hash = (Get-FileHash -LiteralPath $p).Hash
        { Remove-MsixPsf -PackagePath $p -SkipSigning } | Should -Throw "*Application 'B'*PSF was not removed*"
        (Get-FileHash -LiteralPath $p).Hash | Should -Be $hash
    }

    It 'puts the splash image in the PSF config of the application' {
        $image = Join-Path -Path $script:Dir -ChildPath 'splash.png'
        [IO.File]::WriteAllBytes($image, $script:MsixFixturePngBytes)
        $file = Join-Path -Path $script:Dir -ChildPath 'slow.ps1'
        Set-Content -LiteralPath $file -Value 'exit 0'
        $p = New-TestPackage -Name 'splash' -App @{ Id = 'A'; Exe = 'App\a.exe' } -File $script:OwnFile
        Add-TestPsf -Path $p -With @{ AppOptions = (New-MsixPsfStartScriptConfig -AppId 'A' -ScriptPath 'slow.ps1'); AdditionalFiles = $file }
        Add-MsixSplashScreen -PackagePath $p -ImagePath $image -AppId 'A' -SkipSigning
        $r = Read-TestPackage -Path $p
        $r.Config.applications[0].startScript.splashImage | Should -Be 'splash.png'
        $r.Text['Aaa\config.json'] | Should -Be $script:OwnFile.Content
    }

    It 'refuses a splash image without a start script' {
        # PSF stops at a startScript that has no scriptPath.
        $image = Join-Path -Path $script:Dir -ChildPath 'splash.png'
        [IO.File]::WriteAllBytes($image, $script:MsixFixturePngBytes)
        $p = New-TestPackage -Name 'nosplash' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        Add-TestPsf -Path $p -Fixups (& $script:Redirect)
        { Add-MsixSplashScreen -PackagePath $p -ImagePath $image -AppId 'A' -SkipSigning } | Should -Throw '*has no PSF start script*'
    }
}
