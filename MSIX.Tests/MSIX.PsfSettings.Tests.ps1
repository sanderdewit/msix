# What config.json says for each kind of fixup. PSF ignores settings in another
# form, or does not load the fixup, and nothing in the app tells you so.

BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixPsfTestPackage.ps1')
    [xml]$script:Manifest = '<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"><Applications><Application Id="A" Executable="App\a.exe" /></Applications></Package>'

    function Get-ConfigText {
        # The settings of one fixup in the config.json for these fixups.
        param([hashtable[]]$Fixups, [int]$Index = 0)
        $config = New-MsixPsfConfig -Manifest $script:Manifest -Fixups $Fixups | ConvertFrom-Json
        return ConvertTo-Json -InputObject $config.processes[0].fixups[$Index].config -Depth 15 -Compress
    }
}

AfterAll { Remove-Item -LiteralPath $script:Dir -Recurse -Force -ErrorAction SilentlyContinue }

Describe 'Settings in the form PSF reads' -Tag 'Builders' {

    It 'writes <Name>' -ForEach @(
        @{ Name = 'an environment variable'
           Fixup = { New-MsixPsfEnvVarConfig -Variables @{ 'ProgramFiles(x86)' = 5 } }
           Expected = '{"envVars":[{"name":"ProgramFiles\\(x86\\)","value":"5","useregistry":"false"}]}' }
        @{ Name = 'a DLL mapping'
           Fixup = { New-MsixPsfDynamicLibraryConfig -Mappings @{ name = 'a.dll'; filepath = 'VFS/ProgramFilesX64/App/lib/a.dll' } }
           Expected = '{"forcePackageDllUse":true,"relativeDllPaths":[{"name":"a.dll","filepath":"VFS\\ProgramFilesX64\\App\\lib\\a.dll"}]}' }
        @{ Name = 'ModifyKeyAccess'
           Fixup = { New-MsixPsfRegLegacyConfig -Hive HKLM -Access full2maxallowed -Patterns 'SOFTWARE\App\*' }
           Expected = '[{"remediation":[{"type":"ModifyKeyAccess","hive":"HKLM","patterns":["SOFTWARE\\\\App(\\\\.*)?"],"access":"Full2MaxAllowed"}]}]' }
        @{ Name = 'FakeDelete'
           Fixup = { New-MsixPsfRegLegacyConfig -Type fakedelete -Hive HKCU -Patterns 'SOFTWARE\App', 'SOFTWARE\Tool' }
           Expected = '[{"remediation":[{"type":"FakeDelete","hive":"HKCU","patterns":["SOFTWARE\\\\App","SOFTWARE\\\\Tool"]}]}]' }
        @{ Name = 'DeletionMarker, with a rule per key'
           Fixup = { New-MsixPsfRegLegacyConfig -Type DeletionMarker -Hive HKLM -Patterns 'SOFTWARE\App', 'SOFTWARE\Tool\*' }
           Expected = '[{"remediation":[{"type":"DeletionMarker","hive":"HKLM","key":"\\\\*SOFTWARE\\\\+App","patterns":[]},{"type":"DeletionMarker","hive":"HKLM","key":"\\\\*SOFTWARE\\\\+Tool(\\\\+.*)?","patterns":[]}]}]' }
        @{ Name = 'HKLM2HKCU, which has no patterns'
           Fixup = { New-MsixPsfRegLegacyConfig -Type Hklm2Hkcu -Hive HKLM -Patterns '*' }
           Expected = '[{"remediation":[{"type":"HKLM2HKCU","hive":"HKLM"}]}]' }
        @{ Name = 'settings that are in this form already'
           Fixup = { @{ dll = 'RegLegacyFixups.dll'; config = @(@{ remediation = @([ordered]@{ type = 'ModifyKeyAccess'; hive = 'HKCU'; patterns = @('SOFTWARE.App.*'); access = 'RW2R' }) }) } }
           Expected = '[{"remediation":[{"type":"ModifyKeyAccess","hive":"HKCU","patterns":["SOFTWARE.App.*"],"access":"RW2R"}]}]' }
        @{ Name = 'a variable from the registry'
           Fixup = { @{ dll = 'EnvVarFixup.dll'; config = @{ envVars = @([ordered]@{ name = 'JAVA_.*'; value = ''; useregistry = 'true' }) } } }
           Expected = '{"envVars":[{"name":"JAVA_.*","value":"","useregistry":"true"}]}' }
    ) {
        Get-ConfigText (& $Fixup) | Should -BeExactly $Expected
    }

    It 'writes the known folder <Base> as <Expected>' -ForEach @(
        # PSF has a form for known folders too, but in v2026.07.01 such a rule
        # does nothing (measured). It does compare the folder under VFS.
        @{ Base = 'Documents';                Expected = 'VFS/Personal' }
        @{ Base = 'Documents\Contoso\Out';    Expected = 'VFS/Personal/Contoso/Out' }
        @{ Base = 'Desktop/Contoso/';         Expected = 'VFS/ThisPCDesktopFolder/Contoso' }
        @{ Base = '/ProgramData/Contoso';     Expected = 'VFS/Common AppData/Contoso' }
        @{ Base = 'LocalAppData/Contoso';     Expected = 'VFS/Local AppData/Contoso' }
        @{ Base = 'RoamingAppData/Contoso';   Expected = 'VFS/AppData/Contoso' }
        @{ Base = 'programfilesx64/Contoso';  Expected = 'VFS/ProgramFilesX64/Contoso' }
        @{ Base = 'Common AppData/Contoso';   Expected = 'VFS/Common AppData/Contoso' }
        @{ Base = 'thispcdesktopfolder/App';  Expected = 'VFS/ThisPCDesktopFolder/App' }
        @{ Base = 'AppVPackageDrive/App';     Expected = 'VFS/AppVPackageDrive/App' }
    ) {
        $fixups = (New-MsixPsfFileRedirectionConfig -Base 'logs' -Patterns '.*'),
                  (New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative -Base $Base -Patterns '.*\.csv', '.*\.txt')
        $paths = (Get-ConfigText $fixups | ConvertFrom-Json).redirectedPaths
        $paths.PSObject.Properties.Name  | Should -Be 'packageRelative'
        $paths.packageRelative.base      | Should -BeExactly @('logs', $Expected)
        $paths.packageRelative[1].patterns | Should -Be '.*\.csv', '.*\.txt'
    }

    It 'refuses the known folder <Base>' -ForEach @(@{ Base = 'Pictures/Contoso' }, @{ Base = 'UserProgramFiles/App' }, @{ Base = '' }, @{ Base = 'C:/Contoso' }) {
        { New-MsixPsfFileRedirectionConfig -PathType knownFolderRelative -Base $Base -Patterns '.*' } | Should -Throw '*Documents, Desktop, ProgramData*name that PSF has*'
    }

    It 'makes an expression of the key path <Pattern>' -ForEach @(
        @{ Pattern = 'SOFTWARE\App\*';           Yes = 'Software\App', 'SOFTWARE\App\Sub\Key';  No = 'SOFTWARE', 'SOFTWARE\App2', 'SOFTWARE\Other\App' }
        @{ Pattern = 'SOFTWARE\*';               Yes = 'SOFTWARE', 'SOFTWARE\Any\Key';          No = 'SOFTWARE2', 'SYSTEM' }
        @{ Pattern = 'SOFTWARE\App';             Yes = 'SOFTWARE\App';                          No = 'SOFTWARE\App\Sub' }
        @{ Pattern = 'SOFTWARE\Notepad++ (x)\*'; Yes = 'SOFTWARE\Notepad++ (x)\Sub';            No = 'SOFTWARE\Notepad' }
        @{ Pattern = 'SOFTWARE\*\Settings';      Yes = 'SOFTWARE\App\Settings';                 No = 'SOFTWARE\Settings' }
        @{ Pattern = 'SOFTWARE\Ven.dor.*';       Yes = 'SOFTWARE\Ven.dor\App';                  No = 'SOFTWARE\Venxdor\App' }
        @{ Pattern = 'SOFTWARE\\App\\*';         Yes = 'SOFTWARE\App', 'SOFTWARE\App\Sub';      No = 'SOFTWARE\App2' }     # what the recommended command said
        @{ Pattern = '*';                        Yes = 'SOFTWARE\Any'; No = @() }
        @{ Pattern = '.*';                       Yes = 'SOFTWARE\Any'; No = @(); Same = $true }
        @{ Pattern = '^Software\\Vendor.*';      Yes = 'SOFTWARE\Vendor\App'; No = 'SOFTWARE'; Same = $true }
        @{ Pattern = 'SOFTWARE\\(App|Tool)\\.+'; Yes = 'SOFTWARE\Tool\Sub'; No = 'SOFTWARE\Tool'; Same = $true }
    ) {
        $expression = & (Get-Module MSIX) { param($p) _MsixConvertToPsfKeyPattern -Pattern $p } $Pattern
        if ($Same) { $expression | Should -BeExactly $Pattern }
        # '\A' and other letters are not escapes PSF knows.
        $expression | Should -Not -Match '(?<!\\)(?:\\\\)*\\[A-Za-z]'
        # PSF wants the whole key path to match, and ignores case.
        foreach ($key in $Yes) { $key | Should -Match     "^(?:$expression)$" }
        foreach ($key in $No)  { $key | Should -Not -Match "^(?:$expression)$" }
    }

    It 'hides the key <Pattern> however it is opened' -ForEach @(
        @{ Pattern = 'SOFTWARE\App';                Yes = '\SOFTWARE\App', 'SOFTWARE\\App', 'SOFTWARE\App';  No = '\SOFTWARE\App2', '\SOFTWARE\App\Sub' }
        @{ Pattern = 'SOFTWARE\App\*';              Yes = '\SOFTWARE\App', '\SOFTWARE\App\Sub', 'SOFTWARE\App\\Sub'; No = '\SOFTWARE\App2' }
        @{ Pattern = '^SOFTWARE\\(App|Tool)$';      Yes = '\SOFTWARE\Tool', 'SOFTWARE\\App';                No = '\SOFTWARE\Other' }
        @{ Pattern = 'SOFTWARE\\A.p|SYSTEM\\+App'; Yes = '\SOFTWARE\App', '\SYSTEM\App';                   No = '\SOFTWARE\Other' }
    ) {
        # PSF puts two backslashes between the open key and the rest of the
        # path: HKLM + '\\' + 'SOFTWARE\App', compared without 'HKLM\'.
        $text = Get-ConfigText (New-MsixPsfRegLegacyConfig -Type DeletionMarker -Hive HKLM -Patterns $Pattern)
        $expression = ($text | ConvertFrom-Json).remediation.key
        foreach ($key in $Yes) { $key | Should -Match     "^(?:$expression)$" }
        foreach ($key in $No)  { $key | Should -Not -Match "^(?:$expression)$" }
    }

    It 'warns about <Name>' -ForEach @(
        @{ Name = 'an access PSF does not know'; Fixup = { New-MsixPsfRegLegacyConfig -Hive HKLM -Access NotAllowed -Patterns 'SOFTWARE\App' }; Message = "does not know the RegLegacyFixups access 'NotAllowed'" }
        @{ Name = 'a known folder in an old package that PSF does not have'; Fixup = { @{ dll = 'FileRedirectionFixup.dll'; config = @{ redirectedPaths = @{ knownFolderRelative = @(@{ base = 'Pictures'; patterns = @('.*') }) } } } }; Message = "does not know the folder 'Pictures'" }
        @{ Name = 'a rule that covers more than it says'; Fixup = { New-MsixPsfRegLegacyConfig -Type Hklm2Hkcu -Hive HKLM -Patterns 'SOFTWARE\App\*' }; Message = 'every key under HKLM' }
    ) {
        $fixups = @(& $Fixup)
        New-MsixPsfConfig -Manifest $script:Manifest -Fixups $fixups 6>&1 | Out-String -Width 4096 | Should -Match "\[Warning\].*$Message"
    }

    It 'takes the fixups of an accelerator as they are' {
        $file = Join-Path -Path $script:Dir -ChildPath 'recipe.yaml'
        Set-Content -LiteralPath $file -Value @'
PackageName: App
RemediationApproach:
  - SequenceNumber: 1
    Issue:
      Description: Writes next to the program
    Fix:
      FixType: PSF
      FixDetails:
        PSFConfig:
          applications:
            - id: A
              executable: App/a.exe
              workingDirectory: App/
          processes:
            - executable: a
              fixups:
                - dll: FileRedirectionFixup64.dll
                  config:
                    redirectedPaths:
                      packageRelative:
                        - base: App/cfg
                          patterns:
                            - .*\.ini
                          isExclusion: true
                - dll: RegLegacyFixups.dll
                  config:
                    - remediation:
                        - type: FakeDelete
                          hive: HKCU
                          patterns:
                            - ^Software\\App.*
                - dll: EnvVarFixup.dll
                  config:
                    envVars:
                      - name: APP_MODE
                        value: "true"
                        useregistry: "true"
'@
        $recipe = Import-MsixAccelerator -Path $file
        @($recipe.SuggestedFixups).dll      | Should -Be 'FileRedirectionFixup.dll', 'RegLegacyFixups.dll', 'EnvVarFixup.dll'
        @($recipe.SuggestedFixups | ForEach-Object { $_['process'] }) | Should -Be 'a', 'a', 'a'
        @($recipe.AppOptions).Count         | Should -Be 1
        $fixups = [hashtable[]]$recipe.SuggestedFixups
        $config = New-MsixPsfConfig -Manifest $script:Manifest -Fixups $fixups | ConvertFrom-Json
        $files, $registry, $variables = $config.processes[0].fixups
        $rule = @($files.config.redirectedPaths.packageRelative)[0]
        $rule.isExclusion                   | Should -BeOfType ([bool])
        $rule.isExclusion                   | Should -BeTrue
        $rule.patterns                      | Should -Be '.*\.ini'
        $registry.config[0].remediation[0].type        | Should -Be 'FakeDelete'
        $registry.config[0].remediation[0].patterns[0] | Should -BeExactly '^Software\\App.*'
        $variables.config.envVars[0].name        | Should -Be 'APP_MODE'
        $variables.config.envVars[0].value       | Should -BeOfType ([string])
        $variables.config.envVars[0].useregistry | Should -BeOfType ([string])
    }
}

Describe 'Fixups for one program' -Tag 'Builders' {
    # PSF gives a program the fixups of the first expression in processes[] that matches its name.

    BeforeAll {
        function Get-ProcessList {
            # 'expression: fixups' for every entry of processes[], in order.
            param([hashtable[]]$Fixups)
            $config = New-MsixPsfConfig -Manifest $script:Manifest -Fixups $Fixups 6>$null | ConvertFrom-Json
            foreach ($entry in $config.processes) { "$($entry.executable): $(@($entry.fixups | ForEach-Object { $_.dll }) -join ' ')".TrimEnd() }
        }
    }

    It '<Name>' -ForEach @(
        @{ Name = 'a fixup without a process is for the app only'
           Fixups = @{ dll = 'One.dll' }, @{ dll = 'Two.dll'; process = 'helper' }
           Expected = 'a: One.dll', 'helper: Two.dll' }
        @{ Name = 'the app also gets the fixups of an expression that matches it'
           Fixups = @{ dll = 'One.dll' }, @{ dll = 'Two.dll'; process = 'a|helper' }
           Expected = 'a: One.dll Two.dll', 'a|helper: Two.dll' }
        @{ Name = 'the first expression that matches counts, and the others do not add to it'
           Fixups = @{ dll = 'One.dll'; process = 'a.*' }, @{ dll = 'Two.dll'; process = '.*' }, @{ dll = 'Three.dll'; process = 'a.*' }
           Expected = 'a: One.dll Three.dll', 'a.*: One.dll Three.dll', '.*: Two.dll' }
        @{ Name = 'a process without a DLL gets no fixups'
           Fixups = @{ process = 'updater' }, @{ dll = 'One.dll'; process = '.*' }
           Expected = 'a: One.dll', 'updater:', '.*: One.dll' }
    ) {
        Get-ProcessList -Fixups $Fixups | Should -Be $Expected
    }

    It 'the recipe of an accelerator keeps the fixups of each program apart' {
        # They all went to the app, also those of another program.
        $file = Join-Path -Path $script:Dir -ChildPath 'programs.yaml'
        Set-Content -LiteralPath $file -Value @'
PackageName: App
RemediationApproach:
  - SequenceNumber: 1
    Issue:
      Description: The helper writes next to the program
    Fix:
      FixType: PSF
      FixDetails:
        PSFConfig:
          applications:
            - id: A
              executable: App/a.exe
          processes:
            - executable: a
              fixups:
                - dll: One.dll
            - executable: updater
            - executable: .*
              fixups:
                - dll: Two.dll
'@
        Get-ProcessList -Fixups ([hashtable[]](Import-MsixAccelerator -Path $file).SuggestedFixups) | Should -Be 'a: One.dll', 'updater:', '.*: Two.dll'
    }
}

Describe 'A package with settings that PSF could not read' -Tag 'Integration' {
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx is not available' } }

    It 'gets them corrected when PSF is touched again, and says so' {
        # As module versions before 0.75.7 wrote it; the last one up to 0.75.8.
        $old = '{"applications":[{"id":"A","executable":"App/a.exe"}],"processes":[{"executable":"a","fixups":[' +
               '{"dll":"EnvVarFixup.dll","config":{"envVars":{"ONE":"1","TWO":"2"}}},' +
               '{"dll":"RegLegacyFixups.dll","config":{"type":"ModifyKeyAccess","remediation":[{"hive":"HKLM","patterns":["SOFTWARE\\*"],"access":"Full2RW"}]}},' +
               '{"dll":"FileRedirectionFixup.dll","config":{"redirectedPaths":{"knownFolderRelative":[{"base":"Documents/App","patterns":[".*"]}]}}}]}]}'
        $p = New-TestPackage -Name 'old-settings' -App @{ Id = 'A'; Exe = 'App\PsfLauncher64.exe' } -File @(
            @{ Path = 'App\a.exe'; Bytes = (New-TestExe) }, @{ Path = 'App\config.json'; Content = $old }, @{ Path = 'App\PsfRuntime64.dll'; Content = 'x' })

        $log = Add-TestPsf -Path $p -Fixups (New-MsixPsfEnvVarConfig -Variables @{ TWO = 'new' }) 6>&1 | Out-String -Width 4096
        $log | Should -Match "\[Warning\] The settings of EnvVarFixup\.dll for 'a' were in a form that PSF does not read"
        $log | Should -Match "\[Warning\] The settings of RegLegacyFixups\.dll for 'a' were in a form that PSF does not read"
        $log | Should -Match "\[Warning\] The settings of FileRedirectionFixup\.dll for 'a' were in a form that PSF does not read"

        $r = Read-TestPackage -Path $p
        $variables, $registry, $files = $r.Config.processes[0].fixups
        @($variables.config.envVars | ForEach-Object { "$($_.name)=$($_.value)" }) | Should -Be 'ONE=1', 'TWO=new'
        $registry.config[0].remediation[0].type        | Should -Be 'ModifyKeyAccess'
        $registry.config[0].remediation[0].patterns[0] | Should -BeExactly 'SOFTWARE(\\.*)?'
        $files.config.redirectedPaths.packageRelative[0].base | Should -Be 'VFS/Personal/App'

        # Once is enough.
        $again = Add-TestPsf -Path $p 6>&1 | Out-String -Width 4096
        $again | Should -Not -Match 'does not read'
        (Read-TestPackage -Path $p).Text['App\config.json'] | Should -BeExactly $r.Text['App\config.json']
    }
}
