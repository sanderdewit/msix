# Start and end scripts of a package with PSF: the settings that PSF reads, and
# the script that keeps the app from starting when its start script fails.

BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixPsfTestPackage.ps1')
    [xml]$script:Manifest = '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Applications><Application Id="A" Executable="App\a.exe" /></Applications></Package>'
    $script:SetupScript = Join-Path -Path $script:Dir -ChildPath 'setup.ps1'
    Set-Content -LiteralPath $script:SetupScript -Value 'exit 0'

    function Get-StartScript { param([hashtable]$With = @{}) New-MsixPsfStartScriptConfig -AppId 'A' -ScriptPath 'setup.ps1' @With }
    function Get-ConfigEntry {
        # The Application's entry in the config.json for this start script.
        param([hashtable]$With)
        (New-MsixPsfConfig -Manifest $script:Manifest -Fixups @() -AppOptions (Get-StartScript -With $With) 6>$null | ConvertFrom-Json).applications[0]
    }
}

AfterAll {
    Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Module MSIX -ErrorAction SilentlyContinue
}

Describe 'New-MsixPsfStartScriptConfig' -Tag 'Builders' {

    It 'gives the settings that PSF reads from the application, not from the script' {
        # PSF ignored stopOnScriptError where the module wrote it.
        $entry = Get-ConfigEntry -With @{ StopOnScriptError = $true; ExecutionPolicy = 'RemoteSigned' } 6>$null
        $entry.stopOnScriptError   | Should -BeTrue
        $entry.scriptExecutionMode | Should -Be '-ExecutionPolicy RemoteSigned'
        $entry.startScript.PSObject.Properties.Name | Should -Not -Contain 'stopOnScriptError'
        $entry.startScript.PSObject.Properties.Name | Should -Not -Contain 'scriptExecutionMode'
    }

    It 'waits for a script that can stop the app: PSF does not start the app otherwise' {
        (Get-ConfigEntry -With @{ StopOnScriptError = $true }).startScript.waitForScriptToFinish | Should -BeTrue
        (Get-ConfigEntry -With @{}).startScript.waitForScriptToFinish                            | Should -BeFalse
    }

    It 'warns about StopOnScriptError with <Name>' -ForEach @(
        @{ Name = 'EndScript'; Message = 'it runs after the app' }
        @{ Name = 'RunOnce';   Message = 'starts without the script the next time' }
    ) {
        $log = Get-StartScript -With @{ StopOnScriptError = $true; $Name = $true } 6>&1 | Out-String -Width 4096
        $log | Should -Match "\[Warning\] .*$Message"
    }

    It 'has no AllSigned, under which no start script runs' {
        { Get-StartScript -With @{ ExecutionPolicy = 'AllSigned' } } | Should -Throw '*AllSigned*'
    }
}

Describe 'Add-MsixStandardScript -ExecutionPolicy' -Tag 'Scripts' {

    It 'passes it on for <Kind>' -ForEach @(
        @{ Kind = 'startScript'; With = @{} }
        @{ Kind = 'endScript';   With = @{ EndScript = $true } }
    ) {
        $script:Option = $null
        Mock -ModuleName MSIX New-MsixStandardScript { }
        Mock -ModuleName MSIX Add-MsixPsfV2 { $script:Option = @($AppOptions)[0] }
        Add-MsixStandardScript -PackagePath 'C:\app.msix' -AppId 'A' -Name CreateShortcut -Parameters @{ DisplayName = 'x'; Target = 'x.exe' } `
            -ExecutionPolicy RemoteSigned -SkipSigning @With 6>$null
        $script:Option.kind                      | Should -Be $Kind
        $script:Option.block.scriptExecutionMode | Should -Be '-ExecutionPolicy RemoteSigned'
    }
}

Describe 'Start scripts in a package' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'says that a script does not run on most PCs, unless the package has a policy of its own' {
        $p = New-TestPackage -Name 'policy' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        $options = @{ AppOptions = (Get-StartScript); AdditionalFiles = $script:SetupScript }
        Add-TestPsf -Path $p -With $options 6>&1 | Out-String -Width 4096 |
            Should -Match "\[Warning\] The startScript of Application 'A' runs only on PCs that allow scripts"
        $options.AppOptions = Get-StartScript -With @{ ExecutionPolicy = 'RemoteSigned' }
        Add-TestPsf -Path $p -With $options 6>&1 | Out-String -Width 4096 | Should -Not -Match '\[Warning\]'
    }

    It 'adds PSF''s StartingScriptWrapper.ps1, or the module''s when a script can stop the app' {
        $own = & (Get-Module MSIX) { $script:PsfStopOnErrorWrapper }
        $p = New-TestPackage -Name 'wrapper' -App @{ Id = 'A'; Exe = 'App\a.exe' }
        $wrapper = { (Read-TestPackage -Path $p).Text['App\StartingScriptWrapper.ps1'].Trim() }

        Add-TestPsf -Path $p -With @{ AppOptions = (Get-StartScript); AdditionalFiles = $script:SetupScript } 6>$null
        & $wrapper | Should -Be 'exit 0'     # PSF's, a stub in these tests
        Add-TestPsf -Path $p -With @{ AppOptions = @{ id = 'A'; stopOnScriptError = $true } } 6>$null
        & $wrapper | Should -BeExactly $own.Trim()
        Add-TestPsf -Path $p -With @{ AppOptions = @{ id = 'A'; stopOnScriptError = $false } } 6>$null
        & $wrapper | Should -Be 'exit 0'
    }

    It 'corrects a package of an older version, and says that it starts to work' {
        $config = '{"applications":[{"id":"A","executable":"App/a.exe","startScript":{"scriptPath":"App\\setup.ps1","waitForScriptToFinish":false,"stopOnScriptError":true}}],"processes":[{"executable":"a"}]}'
        $p = New-TestPackage -Name 'old' -App @{ Id = 'A'; Exe = 'App\PsfLauncher64.exe' } -File @(
            @{ Path = 'App\a.exe'; Bytes = (New-TestExe) }, @{ Path = 'App\setup.ps1'; Content = 'exit 0' }, @{ Path = 'App\config.json'; Content = $config })
        $log = Add-TestPsf -Path $p 6>&1 | Out-String -Width 4096
        $log | Should -Match "\[Warning\] Application 'A' had stopOnScriptError in its startScript, where PSF does not read it"
        $log | Should -Match '\[Warning\] .*Waiting for the start script is turned on'
        $entry = (Read-TestPackage -Path $p).Config.applications[0]
        $entry.stopOnScriptError                    | Should -BeTrue
        $entry.startScript.waitForScriptToFinish    | Should -BeTrue
        $entry.startScript.PSObject.Properties.Name | Should -Be 'scriptPath', 'waitForScriptToFinish'
    }
}

Describe 'The module''s StartingScriptWrapper.ps1' -Tag 'Scripts' {

    BeforeAll {
        $script:Folder = Join-Path -Path $TestDrive -ChildPath 'Program Files'
        $null = New-Item -ItemType Directory -Path $script:Folder
        [IO.File]::WriteAllText("$script:Folder\StartingScriptWrapper.ps1", (& (Get-Module MSIX) { $script:PsfStopOnErrorWrapper }))

        function Invoke-Wrapper {
            # Runs a start script through the wrapper with the command line of
            # PSF's launcher. The commands that find and stop the launcher are
            # replaced, so that nothing stops.
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '')]
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'Parent', Justification = 'Read by Get-Process below.')]
            param([int]$ExitCode, [string]$Config, [string]$Parent = 'PsfLauncher64')
            [IO.File]::WriteAllText("$script:Folder\setup.ps1", "exit $ExitCode")
            [IO.File]::WriteAllText("$script:Folder\config.json", $Config)
            $seen = @{ Stopped = $null; Message = $null; ExitCode = $null }
            function Get-CimInstance { [pscustomobject]@{ ParentProcessId = 4242 } }
            function Get-Process { param($Id) [pscustomobject]@{ Id = $Id; Name = $Parent } }
            function Stop-Process { param($Id, [switch]$Force) if ($Force) { $seen.Stopped = $Id } }
            function New-Object {
                param($ComObject)
                [pscustomobject]@{ Name = $ComObject } | Add-Member -MemberType ScriptMethod -Name Popup -Value { param($Text) $seen.Message = $Text } -PassThru
            }
            & "$script:Folder\StartingScriptWrapper.ps1" "powershell.exe -ExecutionPolicy Bypass -NoProfile -file `"$script:Folder\setup.ps1`" /x"
            $seen.ExitCode = $LASTEXITCODE
            return $seen
        }
        $script:Stops = '{"applications":[{"id":"B"},{"id":"A","stopOnScriptError":true,"startScript":{"scriptPath":"App\\setup.ps1"}}]}'
    }

    It 'stops the launcher and tells the user when the script fails' {
        $r = Invoke-Wrapper -ExitCode 5 -Config $script:Stops
        $r.Stopped  | Should -Be 4242
        $r.Message  | Should -Be "The app did not start, because its start script 'setup.ps1' failed with exit code 5."
        $r.ExitCode | Should -Be 5
    }

    It 'lets the app start: <Case>' -ForEach @(
        @{ Case = 'the script succeeds';             ExitCode = 0; Config = '{"applications":[{"id":"A","stopOnScriptError":true,"startScript":{"scriptPath":"App\\setup.ps1"}}]}' }
        @{ Case = 'the app has no stopOnScriptError'; ExitCode = 5; Config = '{"applications":[{"id":"A","startScript":{"scriptPath":"App\\setup.ps1"}}]}' }
        @{ Case = 'another script of the package has it'; ExitCode = 5; Config = '{"applications":[{"id":"B","stopOnScriptError":true,"startScript":{"scriptPath":"App\\other.ps1"}}]}' }
        @{ Case = 'the failed script is an end script';   ExitCode = 5; Config = '{"applications":[{"id":"A","stopOnScriptError":true,"endScript":{"scriptPath":"App\\setup.ps1"}}]}' }
    ) {
        $r = Invoke-Wrapper -ExitCode $ExitCode -Config $Config
        $r.Stopped  | Should -BeNullOrEmpty
        $r.Message  | Should -BeNullOrEmpty
        $r.ExitCode | Should -Be $ExitCode
    }

    It 'stops nothing but a launcher of PSF' {
        $r = Invoke-Wrapper -ExitCode 5 -Config $script:Stops -Parent 'powershell'
        $r.Stopped  | Should -BeNullOrEmpty
        $r.ExitCode | Should -Be 5
    }

    It 'shows no message when the package turns PSF''s messages off' {
        $r = Invoke-Wrapper -ExitCode 5 -Config $script:Stops.Replace('{"applications"', '{"enableReportError":false,"applications"')
        $r.Stopped | Should -Be 4242
        $r.Message | Should -BeNullOrEmpty
    }

    It 'reads and runs the same in Windows PowerShell: no character outside ASCII' {
        [IO.File]::ReadAllText("$script:Folder\StartingScriptWrapper.ps1") | Should -Not -Match '[^\x00-\x7F]'
    }
}
