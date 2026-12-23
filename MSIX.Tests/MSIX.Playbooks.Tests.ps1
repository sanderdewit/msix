BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Playbook bus' -Tag 'Playbooks' {

    Context 'Exports + discovery' {
        It 'Get-MsixPlaybook, Find-MsixPlaybook, Invoke-MsixPlaybook are exported' {
            (Get-Command Get-MsixPlaybook    -Module MSIX) | Should -Not -BeNullOrEmpty
            (Get-Command Find-MsixPlaybook   -Module MSIX) | Should -Not -BeNullOrEmpty
            (Get-Command Invoke-MsixPlaybook -Module MSIX) | Should -Not -BeNullOrEmpty
        }

        It 'Discovers the bundled Notepad++ playbook' {
            $pb = Get-MsixPlaybook | Where-Object Name -eq 'Notepad++'
            $pb | Should -Not -BeNullOrEmpty
            $pb.Steps.Count | Should -BeGreaterThan 0
        }

        It 'Loaded playbook objects carry the MsixPlaybook PSTypeName' {
            (Get-MsixPlaybook | Select-Object -First 1).PSObject.TypeNames | Should -Contain 'MsixPlaybook'
        }
    }

    Context 'Matching' {
        BeforeAll {
            $script:TmpHive = Join-Path -Path $env:TEMP -ChildPath "msix-playbook-test-$([guid]::NewGuid().ToString('N').Substring(0,8))"
            New-Item -ItemType Directory -Path $script:TmpHive -Force | Out-Null
            # Synthesise a minimal manifest that the playbook should match.
            $xml = @'
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10">
  <Identity Name="Notepad" Publisher="CN=&quot;Notepad++ Team&quot;" Version="8.9.4.0" ProcessorArchitecture="x64" />
  <Properties>
    <DisplayName>Notepad++</DisplayName>
    <PublisherDisplayName>Notepad++ Team</PublisherDisplayName>
    <Logo>l.png</Logo>
  </Properties>
  <Resources><Resource Language="en-us" /></Resources>
  <Dependencies>
    <TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22000.1" />
  </Dependencies>
  <Applications>
    <Application Id="NOTEPAD" Executable="VFS\ProgramFilesX64\Notepad++\notepad++.exe" EntryPoint="Windows.FullTrustApplication">
      <uap:VisualElements DisplayName="Notepad++" Description="np" BackgroundColor="transparent" Square150x150Logo="l.png" Square44x44Logo="l.png" />
    </Application>
  </Applications>
</Package>
'@
            $script:ManifestPath = Join-Path -Path $script:TmpHive -ChildPath 'AppxManifest.xml'
            [System.IO.File]::WriteAllText($script:ManifestPath, $xml, [System.Text.UTF8Encoding]::new($false))
        }
        AfterAll {
            if (Test-Path -LiteralPath $script:TmpHive) {
                Remove-Item -LiteralPath $script:TmpHive -Recurse -Force -ErrorAction SilentlyContinue
            }
        }

        It 'Find-MsixPlaybook matches the Notepad++ playbook on a Notepad manifest' {
            $matched = Find-MsixPlaybook -PackagePath $script:ManifestPath
            $matched.Name | Should -Contain 'Notepad++'
        }

        It 'Matches a package that someone made with their own identity and certificate' {
            $path = Join-Path $script:TmpHive 'own\AppxManifest.xml'
            $null = New-Item -ItemType Directory -Path (Split-Path $path)
            $xml = [IO.File]::ReadAllText($script:ManifestPath)
            $xml = $xml.Replace('Name="Notepad" Publisher="CN=&quot;Notepad++ Team&quot;"', 'Name="Contoso.Editor" Publisher="CN=Contoso"')
            $xml | Should -Match 'CN=Contoso'
            [IO.File]::WriteAllText($path, $xml)
            (Find-MsixPlaybook -PackagePath $path).Name | Should -Contain 'Notepad++'
        }

        It 'Does not match a package without the program' {
            $path = Join-Path $script:TmpHive 'other\AppxManifest.xml'
            $null = New-Item -ItemType Directory -Path (Split-Path $path)
            [IO.File]::WriteAllText($path, [IO.File]::ReadAllText($script:ManifestPath).Replace('notepad++.exe', 'mynotepad++.exe'))
            (Find-MsixPlaybook -PackagePath $path).Name | Should -Not -Contain 'Notepad++'
        }
    }

    Context 'A playbook file is data' {

        BeforeAll {
            $script:Folder = Join-Path $TestDrive 'books'
            $null = New-Item -ItemType Directory -Path $script:Folder
            function Get-TestPlaybook {
                param([string]$Text)
                [IO.File]::WriteAllText((Join-Path $script:Folder 'test.ps1'), $Text)
                Get-MsixPlaybook -SearchPath $script:Folder 6>$null | Where-Object { $_.SourceFile -like "$($script:Folder)*" }
            }
        }

        It 'reads tables, lists, numbers and switches' {
            $playbook = Get-TestPlaybook "# note`r`nreturn @{ Name = 'One'; Match = @{ IdentityName = 'x' }; Steps = @( @{ Cmdlet = 'Add-MsixCapability'; Args = @{ Names = @('internetClient'); Deep = @{ N = 5; B = `$true } } } ) }"
            $playbook.Name                    | Should -Be 'One'
            $playbook.Steps.Count             | Should -Be 1
            $playbook.Steps[0].Args.Names     | Should -Be 'internetClient'
            $playbook.Steps[0].Args.Deep.N    | Should -Be 5
            $playbook.Steps[0].Args.Deep.B    | Should -BeTrue
        }

        It 'runs nothing in the file: <What>' -ForEach @(
            @{ What = 'a statement before the table'; Text = "Set-Content -LiteralPath 'MARKER' -Value x`r`n@{ Name = 'Bad'; Steps = @(@{ Cmdlet = 'Add-MsixAlias' }) }" }
            @{ What = 'a command as a value';         Text = "@{ Name = (Set-Content -LiteralPath 'MARKER' -Value x -PassThru); Steps = @(@{ Cmdlet = 'Add-MsixAlias' }) }" }
            @{ What = 'a command inside text';        Text = "@{ Name = `"Bad`$(Set-Content -LiteralPath 'MARKER' -Value x)`"; Steps = @(@{ Cmdlet = 'Add-MsixAlias' }) }" }
            @{ What = 'a method call';                Text = "@{ Name = 'Bad'; Steps = @([IO.File]::WriteAllText('MARKER', 'x')) }" }
            @{ What = 'a table piped to a command';   Text = "@{ Name = 'Bad'; Steps = @(1) } | ForEach-Object { Set-Content -LiteralPath 'MARKER' -Value x; `$_ }" }
        ) {
            $marker = Join-Path $TestDrive 'ran.txt'
            Get-TestPlaybook ($Text.Replace('MARKER', $marker)) | Should -BeNullOrEmpty
            $marker | Should -Not -Exist
        }
    }

    Context 'Invoke-MsixPlaybook' {
        It 'Refuses to invoke a cmdlet that is not in the MSIX module' {
            $rogue = [pscustomobject]@{
                PSTypeName = 'MsixPlaybook'
                Name       = 'Rogue'
                Steps      = @(@{ Cmdlet = 'Stop-Computer'; Args = @{} })
                Match      = @{}
            }
            { Invoke-MsixPlaybook -PackagePath 'C:\nope.msix' -Playbook $rogue -DryRun } |
                Should -Throw '*not from the MSIX module*'
        }

        It 'Refuses to invoke an unknown cmdlet' {
            $bad = [pscustomobject]@{
                PSTypeName = 'MsixPlaybook'
                Name       = 'Bad'
                Steps      = @(@{ Cmdlet = 'Does-Not-Exist-9F8B7'; Args = @{} })
                Match      = @{}
            }
            { Invoke-MsixPlaybook -PackagePath 'C:\nope.msix' -Playbook $bad -DryRun } |
                Should -Throw '*unknown cmdlet*'
        }

        It 'A step can only be a command that changes a package' {
            $allowed = & (Get-Module MSIX) {
                foreach ($name in $ExecutionContext.SessionState.Module.ExportedFunctions.Keys) {
                    try { (_MsixGetStepCommand -Name $name -Step 'Step 1').Name } catch { $null = $_ }
                }
            }
            # The whole list: a new command that shows up here must be safe in a playbook from someone else.
            $allowed | Sort-Object | Should -Be @(
                'Add-MsixAlias', 'Add-MsixAppExtension', 'Add-MsixAppExtensionHost', 'Add-MsixAppIsolation', 'Add-MsixAutoPlayHandler'
                'Add-MsixCapability', 'Add-MsixComServerExtension', 'Add-MsixDiagnosticTrace', 'Add-MsixFileExplorerContextMenu'
                'Add-MsixFileTypeAssociation', 'Add-MsixFirewallRule', 'Add-MsixFontExtension', 'Add-MsixFullTrustProcess'
                'Add-MsixLegacyContextMenu', 'Add-MsixLoaderSearchPathOverride', 'Add-MsixPackageCertificate', 'Add-MsixPackageDependency'
                'Add-MsixProtocolHandler', 'Add-MsixPsfV2', 'Add-MsixRuntimeDependency', 'Add-MsixService', 'Add-MsixShareTarget'
                'Add-MsixShellHandlerExtension', 'Add-MsixShellVerbExtension', 'Add-MsixSplashScreen', 'Add-MsixStandardScript'
                'Add-MsixStartMenuFolder', 'Add-MsixStartupTask', 'Add-MsixToastActivator', 'Add-MsixVcRuntimeBundle'
                'Import-MsixSparseShellExtension', 'Remove-MsixAppIsolation', 'Remove-MsixDesktopShortcut', 'Remove-MsixPsf'
                'Remove-MsixShellRegistryArtifact', 'Remove-MsixStartMenuEntry', 'Remove-MsixUninstallerArtifact', 'Remove-MsixUpdaterArtifact'
                'Set-MsixBrandMetadata', 'Set-MsixFileSystemWriteVirtualization', 'Set-MsixInstalledLocationVirtualization'
                'Set-MsixMutablePackageDirectory', 'Set-MsixRegistryWriteVirtualization', 'Update-MsixPackageVersion', 'Update-MsixResourcePri'
            )
        }

        It 'Refuses <Name>' -ForEach @(
            @{ Name = 'Invoke-MsixProcess'; Message = '*does not change a package*' }
            @{ Name = 'Set-MsixLogFile';    Message = '*does not change a package*' }
            @{ Name = 'Add-Msix*';          Message = '*not from the MSIX module*' }
            @{ Name = '';                   Message = '*not from the MSIX module*' }
        ) {
            $marker = Join-Path $TestDrive 'marker.txt'
            $playbook = [pscustomobject]@{ PSTypeName = 'MsixPlaybook'; Name = 'Rogue'; Match = @{}
                Steps = @(@{ Cmdlet = $Name; Args = @{ FilePath = 'cmd.exe'; ArgumentList = @('/c', "echo x>`"$marker`"") } }) }
            { Invoke-MsixPlaybook -PackagePath 'C:\nope.msix' -Playbook $playbook -SkipSigning } | Should -Throw $Message
            $marker | Should -Not -Exist
        }

        It 'Runs the shipped Notepad++ playbook on a package' {
            if (-not (Test-MsixFixtureToolingAvailable)) { Set-ItResult -Skipped -Because 'MakeAppx not available.'; return }
            Add-Type -AssemblyName System.IO.Compression
            $clsid = 'aaaaaaaa-0000-0000-0000-000000000001'
            # Shaped like the real NppShell.msix: an external location package without the DLL.
            $stream = New-Object -TypeName IO.MemoryStream
            $zip    = New-Object -TypeName IO.Compression.ZipArchive -ArgumentList $stream, ([IO.Compression.ZipArchiveMode]::Create), $true
            $writer = New-Object -TypeName IO.StreamWriter -ArgumentList $zip.CreateEntry('AppxManifest.xml').Open()
            $writer.Write('<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10" xmlns:com="http://schemas.microsoft.com/appx/manifest/com/windows10"><Identity Name="NotepadPlusPlus" Publisher="CN=Test" Version="1.0.0.0"/>' +
                '<Applications><Application Id="NotepadPlusPlus" Executable="notepad++.exe"><Extensions><com:Extension Category="windows.comServer"><com:ComServer><com:SurrogateServer DisplayName="Notepad++ Shell Extension">' +
                "<com:Class Id=`"$clsid`" Path=`"NppShell.dll`" ThreadingModel=`"STA`"/></com:SurrogateServer></com:ComServer></com:Extension></Extensions></Application></Applications></Package>")
            $writer.Dispose(); $zip.Dispose()
            $folder = 'VFS\ProgramFilesX64\Notepad++'
            $package = (New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'npp.msix') -Name 'Notepad' -Executable "$folder\notepad++.exe" -Files @(
                @{ Path = "$folder\contextMenu\NppShell.msix"; Bytes = $stream.ToArray() }
                @{ Path = "$folder\contextMenu\NppShell.dll";  Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = "$folder\uninstall.exe";              Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = "$folder\updater\GUP.exe";           Bytes = [byte[]](0x4D, 0x5A) }
            )).PackagePath

            $playbook = Get-MsixPlaybook | Where-Object Name -eq 'Notepad++'
            $result = @(Invoke-MsixPlaybook -PackagePath $package -Playbook $playbook -SkipSigning -Confirm:$false 6>$null)[-1]
            $result.DryRun | Should -BeFalse

            [xml]$m = Get-MsixManifest -Path $package
            $m.SelectSingleNode("//*[local-name()='Class' and @Id='$clsid']").GetAttribute('Path') | Should -Be "$folder\contextMenu\NppShell.dll"
            # Notepad++ may write in its own folder; its AppData stays private.
            $m.SelectSingleNode("//*[local-name()='InstalledLocationVirtualization']")            | Should -Not -BeNullOrEmpty
            $m.SelectSingleNode("//*[local-name()='FileSystemWriteVirtualization']")              | Should -BeNullOrEmpty
            $files = & (Get-Module MSIX) { param($p) _MsixGetPackagePayloadPath -PackagePath $p } $package
            $files | Should -Contain "$folder\notepad++.exe"
            $files | Should -Not -Contain "$folder\contextMenu\NppShell.msix"
            $files | Should -Not -Contain "$folder\uninstall.exe"
        }

        It 'Refuses a step that sets <Name>, before any step runs' -ForEach @(
            @{ Name = 'another output file';           Argument = @{ OutputPath = 'C:\other.msix' };         Parameter = 'OutputPath' }
            @{ Name = 'it in short';                   Argument = @{ UnsignedOut = 'C:\other.msix' };        Parameter = 'UnsignedOutputPath' }
            @{ Name = 'another package';               Argument = @{ PackagePath = 'C:\other.msix' };        Parameter = 'PackagePath' }
            @{ Name = 'a certificate';                 Argument = @{ Pfx = 'C:\other.pfx' };                 Parameter = 'Pfx' }
        ) {
            $package = Join-Path $TestDrive 'untouched.msix'
            Set-Content -LiteralPath $package -Value 'not read'
            Mock -ModuleName MSIX Remove-MsixUninstallerArtifact { throw 'a step ran' }
            $playbook = [pscustomobject]@{ Name = 'Rogue'; Steps = @(
                @{ Cmdlet = 'Remove-MsixUninstallerArtifact'; Args = @{} }
                @{ Cmdlet = 'Update-MsixPackageVersion';      Args = $Argument }) }
            { Invoke-MsixPlaybook -PackagePath $package -Playbook $playbook -SkipSigning } | Should -Throw "Step 2*sets -$Parameter.*"
        }

        It 'Names a step''s argument that the command does not have' {
            $playbook = [pscustomobject]@{ Name = 'Old'; Steps = @(@{ Cmdlet = 'Import-MsixSparseShellExtension'; Args = @{ SparsePackagePath = 'x.msix' } }) }
            { Invoke-MsixPlaybook -PackagePath 'C:\nope.msix' -Playbook $playbook -SkipSigning -DryRun } |
                Should -Throw "Step 1 (Import-MsixSparseShellExtension)*'SparsePackagePath'*"
        }

        It 'DryRun emits a plan summary without executing steps' {
            $pb = Get-MsixPlaybook | Where-Object Name -eq 'Notepad++' | Select-Object -First 1
            $result = Invoke-MsixPlaybook -PackagePath 'C:\nope.msix' -Playbook $pb -DryRun -SkipSigning
            $result.DryRun   | Should -BeTrue
            $result.Playbook | Should -Be 'Notepad++'
            $result.Steps    | Should -BeGreaterThan 0
        }
    }
}
