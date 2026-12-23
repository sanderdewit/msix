BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:Uap10Uri  = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/10'
    $script:Uap18Uri  = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/18'
    $script:RescapUri = 'http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities'
    $script:FoundationUri = 'http://schemas.microsoft.com/appx/manifest/foundation/windows10'

    # The attributes of an Application that is not isolated, and those that
    # Add-MsixAppIsolation writes.
    $script:FullTrust    = 'EntryPoint="Windows.FullTrustApplication"'
    $script:AppContainer = 'EntryPoint="Windows.PartialTrustApplication" uap10:TrustLevel="appContainer" uap10:RuntimeBehavior="packagedClassicApp"'
    $script:AppSilo      = 'EntryPoint="Windows.PartialTrustApplication" uap18:EntryPoint="Isolated.App" uap18:TrustLevel="appContainer" uap18:RuntimeBehavior="appSilo"'
    $script:Rft          = '<rescap:Capability Name="runFullTrust" />'
    $script:Prompt       = '<rescap:Capability Name="isolatedWin32-promptForAccess" />'

    # A manifest. -App is one or more '<Id>|<attributes>|<extensions>'; the
    # program of an app is App\<Id>.exe.
    function script:New-IsolationManifest {
        param([string[]]$App, [string]$Capabilities, [string]$Extensions, [string]$MinVersion = '10.0.17763.0', [string]$MaxVersionTested = '10.0.22621.0')
        $namespaces = foreach ($p in 'uap', 'uap2', 'uap3', 'uap5', 'uap10', 'uap18', 'desktop', 'desktop2', 'desktop4', 'desktop5', 'desktop6', 'com', 'com4', 'rescap') { "xmlns:$p=`"$(Get-MsixManifestNamespaceUri -Prefix $p)`"" }
        $applications = foreach ($a in $App) {
            $id, $attributes, $ext = $a -split '\|', 3
            if ($ext) { $ext = "<Extensions>$ext</Extensions>" }
            "<Application Id=`"$id`" Executable=`"App\$id.exe`" $attributes><uap:VisualElements DisplayName=`"$id`" Description=`"x`" BackgroundColor=`"transparent`" Square150x150Logo=`"Assets\logo.png`" Square44x44Logo=`"Assets\logo.png`" />$ext</Application>"
        }
        if ($Capabilities) { $Capabilities = "<Capabilities>$Capabilities</Capabilities>" }
        if ($Extensions) { $Extensions = "<Extensions>$Extensions</Extensions>" }
        return @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="$script:FoundationUri" $($namespaces -join ' ') IgnorableNamespaces="uap uap2 uap3 uap5 uap10 uap18 desktop desktop2 desktop4 desktop5 desktop6 com com4 rescap">
  <Identity Name="Isolation.Test" Publisher="CN=Test" Version="1.0.0.0" ProcessorArchitecture="x64" />
  <Properties><DisplayName>Test</DisplayName><PublisherDisplayName>Test</PublisherDisplayName><Logo>Assets\logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="$MinVersion" MaxVersionTested="$MaxVersionTested" /></Dependencies>
  <Resources><Resource Language="en-us" /></Resources>
  <Applications>$($applications -join '')</Applications>
  $Capabilities
  $Extensions
</Package>
"@
    }

    # Runs the part that Add-MsixAppIsolation, the pipeline and AutoFix share.
    function script:Invoke-Isolation {
        param([string]$Manifest, [hashtable]$With)
        [xml]$xml = $Manifest
        $script:Log = & (Get-Module MSIX) { param($xml, $with) _MsixApplyAppIsolation -Manifest $xml @with } $xml $With 6>&1 | Out-String -Width 4096
        return $xml
    }

    function script:Get-CapabilityName {
        param([xml]$Manifest)
        return @($Manifest.SelectNodes("/*/*[local-name()='Capabilities']/*") | ForEach-Object { $_.GetAttribute('Name') })
    }

    # Extensions, as the cmdlets of this module and other tools write them.
    $script:Class = '11112222-3333-4444-5555-666677778888'
    $script:Ext = @{
        Alias        = '<uap3:Extension Category="windows.appExecutionAlias" Executable="App\A.exe" EntryPoint="Windows.FullTrustApplication"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="isotest.exe" /></uap3:AppExecutionAlias></uap3:Extension>'
        Task         = '<desktop:Extension Category="windows.startupTask" Executable="App\A.exe" EntryPoint="Windows.FullTrustApplication"><desktop:StartupTask TaskId="T1" Enabled="true" DisplayName="t" /></desktop:Extension>'
        OtherAlias   = '<uap3:Extension Category="windows.appExecutionAlias" Executable="App\other.exe" EntryPoint="Windows.FullTrustApplication"><uap3:AppExecutionAlias><desktop:ExecutionAlias Alias="isoother.exe" /></uap3:AppExecutionAlias></uap3:Extension>'
        Verb         = '<uap3:Extension Category="windows.fileTypeAssociation"><uap3:FileTypeAssociation Name="iso"><uap:SupportedFileTypes><uap:FileType>.iso1</uap:FileType></uap:SupportedFileTypes><uap2:SupportedVerbs><uap3:Verb Id="openit" Parameters="&quot;%1&quot;">Open it</uap3:Verb></uap2:SupportedVerbs></uap3:FileTypeAssociation></uap3:Extension>'
        Share        = '<uap:Extension Category="windows.shareTarget"><uap:ShareTarget><uap:SupportedFileTypes><uap:SupportsAnyFileType /></uap:SupportedFileTypes></uap:ShareTarget></uap:Extension>'
        FullTrust    = '<desktop:Extension Category="windows.fullTrustProcess" Executable="App\other.exe" />'
        ComServer    = "<com:Extension Category=`"windows.comServer`"><com:ComServer><com:SurrogateServer DisplayName=`"s`"><com:Class Id=`"$script:Class`" Path=`"App\ext.dll`" ThreadingModel=`"STA`" /></com:SurrogateServer></com:ComServer></com:Extension>"
        Menu         = "<desktop4:Extension Category=`"windows.fileExplorerContextMenus`"><desktop4:FileExplorerContextMenus><desktop5:ItemType Type=`"*`"><desktop5:Verb Id=`"Verb1`" Clsid=`"$script:Class`" /></desktop5:ItemType></desktop4:FileExplorerContextMenus></desktop4:Extension>"
        Toast        = "<desktop:Extension Category=`"windows.toastNotificationActivation`"><desktop:ToastNotificationActivation ToastActivatorCLSID=`"$script:Class`" /></desktop:Extension>"
        Preview      = "<uap3:Extension Category=`"windows.fileTypeAssociation`"><uap3:FileTypeAssociation Name=`"isop`"><uap:SupportedFileTypes><uap:FileType>.isop</uap:FileType></uap:SupportedFileTypes><desktop2:DesktopPreviewHandler Clsid=`"$script:Class`" /></uap3:FileTypeAssociation></uap3:Extension>"
        PackageCom   = '<com4:Extension Category="windows.comServer"><com4:ComServer><com4:InProcessServer Path="App\ext.dll"><com4:Class Id="11112222-3333-4444-5555-000000000002" ThreadingModel="Both" /></com4:InProcessServer></com4:ComServer></com4:Extension>'
        Firewall     = '<desktop2:Extension Category="windows.firewallRules"><desktop2:FirewallRules Executable="App\A.exe"><desktop2:Rule Direction="in" IPProtocol="TCP" Profile="all" /></desktop2:FirewallRules></desktop2:Extension>'
        Service      = '<desktop6:Extension Category="windows.service" Executable="App\svc.exe" EntryPoint="Windows.FullTrustApplication"><desktop6:Service Name="isosvc" StartupType="manual" StartAccount="localService" /></desktop6:Extension>'
        Certificate  = '<Extension Category="windows.certificates"><Certificates><Certificate StoreName="TrustedPeople" Content="Certs\a.cer" /></Certificates></Extension>'
    }
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Win32 App Isolation capability list' -Tag 'AppIsolation' {

    It 'Get-MsixIsolationCapability returns a list with promptForAccess' {
        (Get-MsixIsolationCapability).Name | Should -Contain 'isolatedWin32-promptForAccess'
    }

    It 'All rescap capabilities follow isolatedWin32- naming' {
        Get-MsixIsolationCapability |
            Where-Object ElementType -eq 'rescap:Capability' |
            ForEach-Object { $_.Name | Should -Match '^isolatedWin32-' }
    }

    It 'Device capabilities have ElementType DeviceCapability' {
        $deviceCaps = @(Get-MsixIsolationCapability | Where-Object ElementType -eq 'DeviceCapability')
        $deviceCaps.Count | Should -BeGreaterThan 0
        $deviceCaps.Name | Should -Contain 'microphone'
        $deviceCaps.Name | Should -Contain 'webcam'
    }

    It 'names only capabilities that Windows knows' {
        # The isolatedWin32 capabilities that Windows builds 26100 and 26300
        # register; the same as Microsoft's list. Others give an app nothing.
        $names = @(Get-MsixIsolationCapability | Where-Object Name -like 'isolatedWin32-*' | ForEach-Object Name | Sort-Object)
        $names | Should -Be @('accessToPublisherDirectory', 'dotNetBreadcrumbStore', 'print', 'profilesRootMinimal', 'promptForAccess',
            'shellExtensionContextMenu', 'sysTrayIcon', 'userProfileMinimal', 'volumeRootMinimal' | ForEach-Object { "isolatedWin32-$_" })
        (Get-MsixIsolationCapability | Where-Object Name -eq 'internetClient').ElementType | Should -Be 'Capability'
    }
}

Describe 'Add-MsixAppIsolation — AppContainer (default, GA)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-ac-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force } }

    It 'switches to PartialTrustApplication + uap10 appContainer/packagedClassicApp and removes runFullTrust' {
        $pkg = Join-Path $script:Dir 'base.msix'
        $out = Join-Path $script:Dir 'ac.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg
        { Add-MsixAppIsolation -PackagePath $fx.PackagePath -OutputPath $out -SkipSigning } | Should -Not -Throw

        [xml]$m = Get-MsixManifest -Path $out
        $app = $m.Package.Applications.Application
        $app.GetAttribute('EntryPoint')                          | Should -Be 'Windows.PartialTrustApplication'
        $app.GetAttribute('TrustLevel', $script:Uap10Uri)        | Should -Be 'appContainer'
        $app.GetAttribute('RuntimeBehavior', $script:Uap10Uri)   | Should -Be 'packagedClassicApp'

        $rft = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'runFullTrust' }
        $rft | Should -BeNullOrEmpty -Because 'runFullTrust must be removed so the app can fall into the AppContainer'

        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }

    It 'does not write any uap18 / appSilo attributes in AppContainer mode' {
        $out = Join-Path $script:Dir 'ac.msix'
        Test-Path -LiteralPath $out | Should -BeTrue -Because 'previous test produced it'
        [xml]$m = Get-MsixManifest -Path $out
        $app = $m.Package.Applications.Application
        $app.GetAttribute('RuntimeBehavior', $script:Uap18Uri) | Should -BeNullOrEmpty
        $app.GetAttribute('EntryPoint', $script:Uap18Uri)      | Should -BeNullOrEmpty
    }

    It 'adds a requested standard capability (internetClient) resolved to its namespace' {
        $pkg = Join-Path $script:Dir 'base2.msix'
        $out = Join-Path $script:Dir 'ac-cap.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg
        Add-MsixAppIsolation -PackagePath $fx.PackagePath -Capabilities internetClient -OutputPath $out -SkipSigning

        [xml]$m = Get-MsixManifest -Path $out
        $cap = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'internetClient' }
        $cap | Should -Not -BeNullOrEmpty
        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }

    It 'ignores isolatedWin32-* capabilities in AppContainer mode (not emitted)' {
        $pkg = Join-Path $script:Dir 'base3.msix'
        $out = Join-Path $script:Dir 'ac-iso.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg
        Add-MsixAppIsolation -PackagePath $fx.PackagePath -Capabilities 'isolatedWin32-promptForAccess' -OutputPath $out -SkipSigning

        [xml]$m = Get-MsixManifest -Path $out
        $iso = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -like 'isolatedWin32-*' }
        $iso | Should -BeNullOrEmpty -Because 'isolatedWin32-* belong to AppSilo mode, not AppContainer'
        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }

    It 'is idempotent: running twice keeps exactly one set of attributes' {
        $out  = Join-Path $script:Dir 'ac.msix'
        $out2 = Join-Path $script:Dir 'ac-again.msix'
        Test-Path -LiteralPath $out | Should -BeTrue
        Add-MsixAppIsolation -PackagePath $out -OutputPath $out2 -SkipSigning
        [xml]$m = Get-MsixManifest -Path $out2
        $app = $m.Package.Applications.Application
        @($app.Attributes | Where-Object { $_.LocalName -eq 'TrustLevel' }).Count | Should -Be 1
        $app.GetAttribute('TrustLevel', $script:Uap10Uri) | Should -Be 'appContainer'
    }
}

Describe 'Add-MsixAppIsolation — AppSilo (preview)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-silo-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force } }

    It 'sets PartialTrust + uap18 Isolated.App/appContainer/appSilo, removes runFullTrust, raises MinVersion to 26100' {
        $pkg = Join-Path $script:Dir 'base.msix'
        $out = Join-Path $script:Dir 'silo.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg
        Add-MsixAppIsolation -PackagePath $fx.PackagePath -Mode AppSilo -OutputPath $out -SkipSigning

        [xml]$m = Get-MsixManifest -Path $out
        $app = $m.Package.Applications.Application
        $app.GetAttribute('EntryPoint')                        | Should -Be 'Windows.PartialTrustApplication'
        $app.GetAttribute('EntryPoint', $script:Uap18Uri)      | Should -Be 'Isolated.App'
        $app.GetAttribute('TrustLevel', $script:Uap18Uri)      | Should -Be 'appContainer'
        $app.GetAttribute('RuntimeBehavior', $script:Uap18Uri) | Should -Be 'appSilo'

        $rft = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'runFullTrust' }
        $rft | Should -BeNullOrEmpty

        $tdf = @($m.Package.Dependencies.TargetDeviceFamily) | Where-Object { $_.GetAttribute('Name') -eq 'Windows.Desktop' }
        $tdf.GetAttribute('MinVersion') | Should -Be '10.0.26100.0'
        $tdf.GetAttribute('MaxVersionTested') | Should -Be '10.0.26226.0' -Because 'Windows ignores the uap18 attributes below that'

        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }

    It 'emits the default isolatedWin32-promptForAccess as a rescap:Capability' {
        $out = Join-Path $script:Dir 'silo.msix'
        Test-Path -LiteralPath $out | Should -BeTrue
        [xml]$m = Get-MsixManifest -Path $out
        $cap = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.NamespaceURI -eq $script:RescapUri -and $_.GetAttribute('Name') -eq 'isolatedWin32-promptForAccess' }
        $cap | Should -Not -BeNullOrEmpty
    }
}

Describe 'Add-MsixAppIsolation — PSF detection' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-psf-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force } }

    It 'isolates a PSF-launched package, and warns when it uses file redirection' {
        # Measured: PSF works in an AppContainer, but its file redirection fixup
        # does not load there.
        $config = '{ "applications": [ { "id": "App", "executable": "App/app.exe" } ], "processes": [ { "executable": ".*", "fixups": [ { "dll": "<dll>" } ] } ] }'
        foreach ($dll in 'FileRedirectionFixup64.dll', 'EnvVarFixup64.dll') {
            $out = Join-Path $script:Dir "psf-$dll.msix"
            $fx  = New-MsixTestFixture -OutputPath (Join-Path $script:Dir 'psf-base.msix') -Executable 'PsfLauncher64.exe' -Files @{ Path = 'config.json'; Content = $config.Replace('<dll>', $dll) }
            $log = Add-MsixAppIsolation -PackagePath $fx.PackagePath -OutputPath $out -SkipSigning 6>&1 | Out-String -Width 4096
            if ($dll -like 'File*') { $log | Should -Match 'file redirection of the Package Support Framework' } else { $log | Should -Not -Match 'Package Support Framework' }
            (Test-MsixIsolation -PackagePath $out).WouldIsolate | Should -BeTrue
            if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
        }
    }
}

Describe 'Remove-MsixAppIsolation reverses isolation (real package)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Uap10Uri  = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/10'
        $script:Uap18Uri  = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/18'
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-rm-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force } }

    It 'restores Windows.FullTrustApplication + runFullTrust and strips the isolation attributes' {
        $pkg = Join-Path $script:Dir 'base.msix'
        $iso = Join-Path $script:Dir 'iso.msix'
        $rm  = Join-Path $script:Dir 'deiso.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg
        Add-MsixAppIsolation -PackagePath $fx.PackagePath -OutputPath $iso -SkipSigning
        Remove-MsixAppIsolation -PackagePath $iso -OutputPath $rm -SkipSigning

        [xml]$m = Get-MsixManifest -Path $rm
        $app = $m.Package.Applications.Application
        $app.GetAttribute('EntryPoint')                        | Should -Be 'Windows.FullTrustApplication'
        $app.GetAttribute('TrustLevel', $script:Uap10Uri)      | Should -BeNullOrEmpty
        $app.GetAttribute('RuntimeBehavior', $script:Uap10Uri) | Should -BeNullOrEmpty

        $rft = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'runFullTrust' }
        $rft | Should -Not -BeNullOrEmpty -Because 'a full-trust packaged app needs runFullTrust restored'

        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }

    It 'touches only the apps that are isolated, and sets MinVersion back on request' {
        $xml = New-IsolationManifest -App "A|$script:AppSilo|$($script:Ext.Alias.Replace('FullTrust', 'PartialTrust'))", 'U|EntryPoint="My.UwpApp"' -Capabilities $script:Prompt -MinVersion '10.0.26100.0' -MaxVersionTested '10.0.26226.0'
        $pkg = Join-Path $script:Dir 'two.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg -ManifestXml $xml -Executable 'App\A.exe' -Files @{ Path = 'App\U.exe'; Content = 'MZ' }
        $log = Remove-MsixAppIsolation -PackagePath $pkg -OutputPath (Join-Path $script:Dir 'two-back.msix') -SkipSigning 6>&1 | Out-String -Width 4096
        $log | Should -Match '-MinVersion'
        { Remove-MsixAppIsolation -PackagePath $pkg -MinVersion 10.0.17763 -SkipSigning } | Should -Throw '*MinVersion*' -Because 'a version in a manifest has four parts'
        Remove-MsixAppIsolation -PackagePath $pkg -OutputPath (Join-Path $script:Dir 'two-back2.msix') -MinVersion 10.0.17763.0 -SkipSigning 6>$null

        [xml]$m = Get-MsixManifest -Path (Join-Path $script:Dir 'two-back2.msix')
        @($m.Package.Applications.Application | ForEach-Object { $_.GetAttribute('EntryPoint') }) | Should -Be @('Windows.FullTrustApplication', 'My.UwpApp')
        $m.SelectSingleNode("//*[@Category='windows.appExecutionAlias']").GetAttribute('EntryPoint') | Should -Be 'Windows.FullTrustApplication'
        Get-CapabilityName $m | Should -Be @('runFullTrust')
        $m.Package.Dependencies.TargetDeviceFamily.GetAttribute('MinVersion') | Should -Be '10.0.17763.0'
        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }
}

Describe 'Invoke-MsixPipeline AppIsolation stage (real package, issue #97)' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        if (-not $script:ToolingAvailable) { Write-Warning 'Integration tests SKIPPED: MakeAppx not resolvable.' }
        $script:Uap10Uri = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/10'
        $script:Uap18Uri = 'http://schemas.microsoft.com/appx/manifest/uap/windows10/18'
        $script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-pipe-iso-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        New-Item -ItemType Directory -Path $script:Dir -Force | Out-Null
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }
    AfterAll { if ($script:Dir -and (Test-Path -LiteralPath $script:Dir)) { Remove-Item -LiteralPath $script:Dir -Recurse -Force } }

    It 'default AppContainer mode: PartialTrust + uap10 attrs + runFullTrust removed (not the old capability-only shape)' {
        $pkg = Join-Path $script:Dir 'base.msix'
        $out = Join-Path $script:Dir 'pipe-ac.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg

        Invoke-MsixPipeline -PackagePath $fx.PackagePath -OutputPath $out -Config @{
            AppIsolation = @{ Mode = 'AppContainer' }
            Signing      = @{ Skip = $true }
        }

        [xml]$m = Get-MsixManifest -Path $out
        $app = $m.Package.Applications.Application
        $app.GetAttribute('EntryPoint')                        | Should -Be 'Windows.PartialTrustApplication'
        $app.GetAttribute('TrustLevel', $script:Uap10Uri)      | Should -Be 'appContainer'
        $app.GetAttribute('RuntimeBehavior', $script:Uap10Uri) | Should -Be 'packagedClassicApp'

        $rft = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'runFullTrust' }
        $rft | Should -BeNullOrEmpty -Because 'the pipeline must apply the same model as Add-MsixAppIsolation'

        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }

    It 'AppSilo mode: uap18 silo attrs + default isolatedWin32-promptForAccess + MinVersion 26100' {
        $pkg = Join-Path $script:Dir 'base2.msix'
        $out = Join-Path $script:Dir 'pipe-silo.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg

        Invoke-MsixPipeline -PackagePath $fx.PackagePath -OutputPath $out -Config @{
            AppIsolation = @{ Mode = 'AppSilo' }
            Signing      = @{ Skip = $true }
        }

        [xml]$m = Get-MsixManifest -Path $out
        $app = $m.Package.Applications.Application
        $app.GetAttribute('EntryPoint')                        | Should -Be 'Windows.PartialTrustApplication'
        $app.GetAttribute('RuntimeBehavior', $script:Uap18Uri) | Should -Be 'appSilo'
        $app.GetAttribute('EntryPoint', $script:Uap18Uri)      | Should -Be 'Isolated.App'

        $cap = $m.Package.Capabilities.ChildNodes |
            Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -eq 'isolatedWin32-promptForAccess' }
        $cap | Should -Not -BeNullOrEmpty -Because 'AppSilo default capability must be applied by the pipeline too'

        $tdf = @($m.Package.Dependencies.TargetDeviceFamily) | Where-Object { $_.GetAttribute('Name') -eq 'Windows.Desktop' }
        $tdf.GetAttribute('MinVersion') | Should -Be '10.0.26100.0'

        if (Test-Path -LiteralPath $fx.StagingFolder) { Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force }
    }
}

# What Windows makes of a manifest was read from the token of the running app in
# Windows Sandbox (build 26100, December 2026).
Describe 'Test-MsixIsolation says what the process gets' -Tag 'AppIsolation' {

    It '<What>: <Mode>' -ForEach @(
        @{ What = 'a normal app';                                         Attributes = 'FullTrust';    Capabilities = 'Rft';    Mode = 'None';         Isolates = $false }
        @{ What = 'AppContainer attributes';                              Attributes = 'AppContainer'; Capabilities = '';       Mode = 'AppContainer'; Isolates = $true }
        @{ What = 'AppContainer attributes with runFullTrust';            Attributes = 'AppContainer'; Capabilities = 'Rft';    Mode = 'AppContainer'; Isolates = $true; Notes = 'internet' }
        @{ What = 'AppContainer with isolatedWin32, which cannot start';  Attributes = 'AppContainer'; Capabilities = 'Prompt'; Mode = 'AppContainer'; Isolates = $false; Reasons = 'does not start' }
        @{ What = 'uap18 attributes';                                     Attributes = 'AppSilo';      Capabilities = 'Prompt'; Mode = 'AppSilo';      Isolates = $true }
        @{ What = 'uap18 attributes, MaxVersionTested too low';           Attributes = 'AppSilo';      Capabilities = '';       Mode = 'AppContainer'; Isolates = $true;  Max = '10.0.26100.0'; Notes = 'ignores the uap18' }
        @{ What = 'the same with isolatedWin32, which cannot start';      Attributes = 'AppSilo';      Capabilities = 'Prompt'; Mode = 'AppContainer'; Isolates = $false; Max = '10.0.26100.0'; Reasons = 'does not start'; Notes = 'ignores the uap18' }
        @{ What = 'uap18 on a full-trust entry point';                    Attributes = 'FullSilo';     Capabilities = 'Rft';    Mode = 'AppSilo';      Isolates = $true;  Notes = 'internet' }
        @{ What = 'the same, MaxVersionTested too low';                   Attributes = 'FullSilo';     Capabilities = 'Rft';    Mode = 'None';         Isolates = $false; Max = '10.0.26100.0'; Reasons = 'ignores the uap18' }
    ) {
        $script:FullSilo = $script:AppSilo.Replace('PartialTrust', 'FullTrust')
        $caps = if ($Capabilities) { Get-Variable -Name $Capabilities -Scope Script -ValueOnly }
        if (-not $Max) { $Max = '10.0.26226.0' }
        $path = Join-Path $TestDrive 'AppxManifest.xml'
        New-IsolationManifest -App "A|$(Get-Variable -Name $Attributes -Scope Script -ValueOnly)" -Capabilities $caps -MinVersion '10.0.26100.0' -MaxVersionTested $Max | Set-Content -LiteralPath $path -Encoding UTF8
        $status = Test-MsixIsolation -PackagePath $path
        $status.Mode | Should -Be $Mode
        $status.WouldIsolate | Should -Be $Isolates
        if ($Reasons) { $status.Reasons -join ' ' | Should -Match $Reasons }
        if ($Notes) { $status.Notes -join ' ' | Should -Match $Notes } else { $status.Notes | Should -BeNullOrEmpty }
    }

    It 'names an extension that still starts a program at full trust' {
        $path = Join-Path $TestDrive 'AppxManifest.xml'
        New-IsolationManifest -App "A|$script:AppSilo|$($script:Ext.FullTrust)" -Capabilities $script:Rft -MinVersion '10.0.26100.0' -MaxVersionTested '10.0.26226.0' | Set-Content -LiteralPath $path -Encoding UTF8
        (Test-MsixIsolation -PackagePath $path).Notes -join ' ' | Should -Match "'windows.fullTrustProcess' starts 'App\\other.exe' at full trust"
    }

    It 'says that Windows does not install a certificate with an isolatedWin32-* capability' {
        $path = Join-Path $TestDrive 'AppxManifest.xml'
        foreach ($capabilities in $script:Prompt, '<Capability Name="internetClient" />') {
            New-IsolationManifest -App "A|$script:AppSilo" -Capabilities $capabilities -Extensions $script:Ext.Certificate -MinVersion '10.0.26100.0' -MaxVersionTested '10.0.26226.0' | Set-Content -LiteralPath $path -Encoding UTF8
            $status = Test-MsixIsolation -PackagePath $path
            $status.Mode | Should -Be 'AppSilo'
            if ($capabilities -eq $script:Prompt) { $status.Reasons -join ' ' | Should -Match 'certificate.*isolatedWin32-promptForAccess.*does not install' }
            $status.WouldIsolate | Should -Be ($capabilities -ne $script:Prompt)
        }
    }
}

Describe 'Add-MsixAppIsolation on packages with more in them' -Tag 'AppIsolation' {

    It 'isolates an alias or startup task of the app too (<Mode>)' -ForEach @(@{ Mode = 'AppContainer'; EntryPoint = 'Windows.PartialTrustApplication' }, @{ Mode = 'AppSilo'; EntryPoint = '' }) {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.Alias)$($script:Ext.Task)" -Capabilities $script:Rft) @{ Mode = $Mode }
        # In a silo they have to inherit: Windows has no silo for an extension.
        @($m.SelectNodes("//*[local-name()='Extension']") | ForEach-Object { $_.GetAttribute('EntryPoint') }) | Should -Be @($EntryPoint, $EntryPoint)
        Get-CapabilityName $m | Should -BeNullOrEmpty
    }

    It 'warns when an extension keeps starting another program at full trust' {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.OtherAlias)$($script:Ext.FullTrust)" -Capabilities $script:Rft) @{ Mode = 'AppSilo' }
        $script:Log | Should -Match "'windows.appExecutionAlias' of Application 'A' still starts 'App\\other.exe' at full trust"
        $script:Log | Should -Match "'windows.fullTrustProcess' of Application 'A' still starts 'App\\other.exe' at full trust"
        Get-CapabilityName $m | Should -Be @('runFullTrust')
    }

    It 'warns that a service stays outside the isolation (<Mode>)' -ForEach @(@{ Mode = 'AppContainer' }, @{ Mode = 'AppSilo' }) {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.Service)" -Capabilities $script:Rft) @{ Mode = $Mode }
        $script:Log | Should -Match "'windows.service' of Application 'A' still starts 'App\\svc.exe' at full trust"
        $m.SelectSingleNode("//*[@Category='windows.service']").GetAttribute('EntryPoint') | Should -Be 'Windows.FullTrustApplication'
        Get-CapabilityName $m | Should -Be @('runFullTrust')
    }

    It 'names what an app in a plain AppContainer cannot have: <Category>' -ForEach @(
        @{ Extension = 'ComServer'; Category = 'windows.comServer.*-RemoveComServer.*-Mode AppSilo' }
        @{ Extension = 'Toast';     Category = 'windows.toastNotificationActivation.*-Mode AppSilo' }
        @{ Extension = 'Share';     Category = 'windows.shareTarget.*-Mode AppSilo' }
        @{ Extension = 'FullTrust'; Category = 'windows.fullTrustProcess.*-Mode AppSilo' }
        @{ Extension = 'Verb';      Category = 'windows.fileTypeAssociation with a verb that has Parameters.*-Mode AppSilo' }
    ) {
        $xml = New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext[$Extension])" -Capabilities $script:Rft
        $said = try { $null = Invoke-Isolation $xml @{ Mode = 'AppContainer' }; '' } catch { $_.Exception.Message }
        $said | Should -Match $Category
        { Invoke-Isolation $xml @{ Mode = 'AppSilo' } } | Should -Not -Throw
    }

    It '-AppId isolates one app and leaves the other one able to run' {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust", "B|$script:FullTrust" -Capabilities $script:Rft) @{ Mode = 'AppContainer'; AppId = 'A' }
        @($m.Package.Applications.Application | ForEach-Object { $_.GetAttribute('EntryPoint') }) | Should -Be @('Windows.PartialTrustApplication', 'Windows.FullTrustApplication')
        Get-CapabilityName $m | Should -Be @('runFullTrust')
        $script:Log | Should -Match "Application 'B'"
    }

    It 'leaves a UWP app alone' {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust", 'U|EntryPoint="My.UwpApp"' -Capabilities $script:Rft) @{}
        @($m.Package.Applications.Application | ForEach-Object { $_.GetAttribute('EntryPoint') }) | Should -Be @('Windows.PartialTrustApplication', 'My.UwpApp')
        { Invoke-Isolation (New-IsolationManifest -App 'U|EntryPoint="My.UwpApp"') @{} } | Should -Throw '*no Win32 app*'
    }

    It '-RemoveComServer takes the COM server of the app and what needs it, and nothing of another app' {
        $other = $script:Ext.ComServer.Replace($script:Class, '99992222-3333-4444-5555-666677778888')
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.ComServer)$($script:Ext.Menu)$($script:Ext.Toast)$($script:Ext.Preview)", "B|$script:FullTrust|$other" -Capabilities $script:Rft -Extensions $script:Ext.PackageCom) @{ AppId = 'A'; RemoveComServer = $true }
        $a, $b = @($m.Package.Applications.Application)
        @($a.SelectNodes(".//*[local-name()='Extension']/@Category") | ForEach-Object Value) | Should -Be @('windows.fileTypeAssociation')
        $a.SelectSingleNode(".//*[local-name()='FileType']").InnerText | Should -Be '.isop'
        $a.SelectSingleNode(".//*[local-name()='DesktopPreviewHandler']") | Should -BeNullOrEmpty
        @($b.SelectNodes(".//*[local-name()='Extension']/@Category") | ForEach-Object Value) | Should -Be @('windows.comServer')
        @($m.SelectNodes("/*/*[local-name()='Extensions']/*/@Category") | ForEach-Object Value) | Should -Be @('windows.comServer') -Because 'app B may use the one on package level'
    }

    It '-RemoveComServer for the whole package also takes the COM server on package level, so that runFullTrust can go' {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust" -Capabilities $script:Rft -Extensions $script:Ext.PackageCom) @{ RemoveComServer = $true }
        $m.SelectSingleNode("/*/*[local-name()='Extensions']") | Should -BeNullOrEmpty
        Get-CapabilityName $m | Should -BeNullOrEmpty
    }

    It 'writes a network capability as a plain Capability in AppSilo mode' {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust" -Capabilities $script:Rft) @{ Mode = 'AppSilo'; Capabilities = 'internetClient', 'isolatedWin32-print', 'isolatedWin32-internetClient' }
        $m.SelectSingleNode("//*[@Name='internetClient']").NamespaceURI | Should -Be $script:FoundationUri
        $m.SelectSingleNode("//*[@Name='isolatedWin32-print']").NamespaceURI | Should -Be $script:RescapUri
        $script:Log | Should -Match "does not know the capability 'isolatedWin32-internetClient'.*Use 'internetClient' instead"
    }

    It 'names the capability for an Explorer context menu in a silo, unless the package gets it' {
        $xml = New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.ComServer)$($script:Ext.Menu)" -Capabilities $script:Rft
        $null = Invoke-Isolation $xml @{ Mode = 'AppSilo' }
        $script:Log | Should -Match 'has an Explorer context menu.*isolatedWin32-shellExtensionContextMenu'
        $null = Invoke-Isolation $xml @{ Mode = 'AppSilo'; Capabilities = 'isolatedWin32-shellExtensionContextMenu' }
        $script:Log | Should -Not -Match 'has an Explorer context menu'
    }

    It 'lets an app start its own COM server from a silo, and no longer without the isolation' {
        $theirs = 'O:BAG:BAD:(A;;11;;;BA)'
        $two = $script:Ext.ComServer + $script:Ext.ComServer.Replace('DisplayName="s"', "DisplayName=`"t`" LaunchAndActivationPermission=`"$theirs`"")
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust|$two", "B|$script:FullTrust|$($script:Ext.ComServer)" -Capabilities $script:Rft) @{ Mode = 'AppSilo'; AppId = 'A' }
        $a, $b = @($m.Package.Applications.Application)
        $permission = { param($app) @($app.SelectNodes(".//*[local-name()='SurrogateServer']") | ForEach-Object { $_.GetAttribute('LaunchAndActivationPermission') }) }

        $ours, $kept = & $permission $a
        $kept | Should -Be $theirs
        & $permission $b | Should -Be '' -Because 'B is not isolated'
        $allowed = @([Security.AccessControl.RawSecurityDescriptor]::new($ours).DiscretionaryAcl | ForEach-Object { $_.SecurityIdentifier.Value })
        $allowed | Should -Contain 'S-1-5-4' -Because 'the user starts it from outside'
        @($allowed -like 'S-1-15-3-1024-1365790099-*').Count | Should -Be 1 -Because 'that is the capability runFullTrust, which the app has'
        $allowed | Should -Not -Contain 'S-1-15-2-1' -Because 'that is every app in an AppContainer'

        & (Get-Module MSIX) { param($app) _MsixSetApplicationIsolation -Application $app -Mode None } $a
        & $permission $a | Should -Be @('', $theirs)
    }

    It 'goes from AppSilo to AppContainer and back without leftovers' {
        $m = Invoke-Isolation (New-IsolationManifest -App "A|$script:AppSilo" -Capabilities ($script:Prompt + '<Capability Name="internetClient" />')) @{ Mode = 'AppContainer' }
        $app = $m.Package.Applications.Application
        $app.GetAttribute('RuntimeBehavior', $script:Uap18Uri) | Should -BeNullOrEmpty
        $app.GetAttribute('RuntimeBehavior', $script:Uap10Uri) | Should -Be 'packagedClassicApp'
        Get-CapabilityName $m | Should -Be @('internetClient') -Because 'an app in a plain AppContainer does not start with isolatedWin32-*'

        $m = Invoke-Isolation $m.OuterXml @{ Mode = 'AppSilo'; Capabilities = 'isolatedWin32-promptForAccess' }
        $m.Package.Applications.Application.GetAttribute('RuntimeBehavior', $script:Uap10Uri) | Should -BeNullOrEmpty
        $m.Package.Applications.Application.GetAttribute('RuntimeBehavior', $script:Uap18Uri) | Should -Be 'appSilo'
        Get-CapabilityName $m | Should -Contain 'isolatedWin32-promptForAccess'
    }

    It 'refuses a silo next to a plain AppContainer when the second one would not start' {
        $xml = New-IsolationManifest -App "A|$script:FullTrust", "B|$script:AppContainer" -Capabilities $script:Rft
        { Invoke-Isolation $xml @{ Mode = 'AppSilo'; AppId = 'A'; Capabilities = 'isolatedWin32-promptForAccess' } } | Should -Throw '*does not start*'
        { Invoke-Isolation $xml @{ Mode = 'AppSilo'; AppId = 'A'; Capabilities = @() } } | Should -Not -Throw
    }

    It 'refuses a certificate in the package with an isolatedWin32-* capability' {
        $xml = New-IsolationManifest -App "A|$script:FullTrust" -Capabilities $script:Rft -Extensions $script:Ext.Certificate
        { Invoke-Isolation $xml @{ Mode = 'AppSilo'; Capabilities = 'isolatedWin32-promptForAccess' } } | Should -Throw '*certificate*does not install*isolatedWin32-promptForAccess*'
        foreach ($with in @{ Mode = 'AppSilo'; Capabilities = @() }, @{ Mode = 'AppSilo'; Capabilities = 'internetClient' }, @{ Mode = 'AppContainer' }) {
            { Invoke-Isolation $xml $with } | Should -Not -Throw
        }
    }

    It 'warns when MakeAppx is too old for what the app keeps in a silo' {
        $null = New-Item -ItemType File -Path (Join-Path $TestDrive 'old\App\A.exe') -Value 'MZ' -Force
        $with = @{ Mode = 'AppSilo'; PackageRoot = (Join-Path $TestDrive 'old') }
        $menu = New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.ComServer)$($script:Ext.Menu)" -Capabilities $script:Rft
        Mock -ModuleName MSIX _MsixGetMakeAppxVersion { [version]'10.0.22621.5040' }
        $null = Invoke-Isolation $menu $with
        $script:Log | Should -Match 'MakeAppx 10\.0\.22621\.5040.*windows\.comServer, windows\.fileExplorerContextMenus.*Install-MsixSdkTool'
        $null = Invoke-Isolation (New-IsolationManifest -App "A|$script:FullTrust|$($script:Ext.Alias)" -Capabilities $script:Rft) $with
        $script:Log | Should -Not -Match 'MakeAppx'
        Mock -ModuleName MSIX _MsixGetMakeAppxVersion { [version]'10.0.26100.4654' }
        $null = Invoke-Isolation $menu $with
        $script:Log | Should -Not -Match 'MakeAppx'
    }

    It 'refuses a program without relocation information (<Mode>)' -ForEach @(@{ Mode = 'AppContainer' }, @{ Mode = 'AppSilo' }) {
        $null = New-Item -ItemType Directory -Path (Join-Path $TestDrive 'pe\App') -Force
        $xml = New-IsolationManifest -App "A|$script:FullTrust" -Capabilities $script:Rft
        # A PE header: 'MZ', its offset at 0x3C, 'PE', and the characteristics.
        foreach ($characteristics in 0x23, 0x22) {
            $bytes = [byte[]]::new(512); $bytes[0] = 0x4D; $bytes[1] = 0x5A; $bytes[0x3C] = 0x80; $bytes[0x80] = 0x50; $bytes[0x81] = 0x45; $bytes[0x80 + 22] = $characteristics
            [IO.File]::WriteAllBytes((Join-Path $TestDrive 'pe\App\A.exe'), $bytes)
            $said = try { $null = Invoke-Isolation $xml @{ Mode = $Mode; PackageRoot = (Join-Path $TestDrive 'pe') }; 'isolated' } catch { $_.Exception.Message }
            if ($characteristics -eq 0x23) { $said | Should -Match "'App\\A.exe' has no relocation information" } else { $said | Should -Be 'isolated' }
        }
    }
}

Describe 'MakeAppx accepts an isolated package with extensions' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        $makeAppx = if ($script:ToolingAvailable) { Get-Item -LiteralPath (& (Get-Module MSIX) { _MsixToolPath -Name 'MakeAppx.exe' }) }
        $script:KnowsSilo = $makeAppx.VersionInfo.FileBuildPart -ge 26100
    }
    BeforeEach {
        if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' }
        if (-not $script:KnowsSilo -and 'AppSilo' -in $Mode, $With.Mode) { Set-ItResult -Skipped -Because 'this MakeAppx does not know the silo; that takes Windows SDK 10.0.26100.' }
    }

    It '<What>' -ForEach @(
        @{ What = 'AppSilo, with everything'; Extensions = 'Task', 'OtherAlias', 'Verb', 'Share', 'FullTrust', 'ComServer', 'Menu', 'Toast', 'Preview'; With = @{ Mode = 'AppSilo' }; Kept = 9; Rft = $true }
        @{ What = 'AppSilo without its COM server'; Extensions = 'Alias', 'Task', 'Verb', 'Share', 'ComServer', 'Menu', 'Toast', 'Preview'; With = @{ Mode = 'AppSilo'; RemoveComServer = $true }; Kept = 5; Rft = $false }
        @{ What = 'AppContainer without its COM server'; Extensions = 'Task', 'OtherAlias', 'ComServer', 'Menu', 'Toast', 'Preview'; With = @{ RemoveComServer = $true }; Kept = 3; Rft = $false }
        @{ What = 'AppContainer for one app of two, with a firewall rule'; Extensions = 'Alias'; Package = 'Firewall'; Second = $true; With = @{ AppId = 'A' }; Kept = 2; Rft = $true }
    ) {
        $apps = @("A|$script:FullTrust|$(($Extensions | ForEach-Object { $script:Ext[$_] }) -join '')")
        if ($Second) { $apps += "B|$script:FullTrust" }
        $packageExt = if ($Package) { $script:Ext[$Package] }
        $files = foreach ($name in 'B.exe', 'other.exe', 'ext.dll') { @{ Path = "App\$name"; Content = 'MZ' } }
        $pkg = Join-Path $TestDrive 'full.msix'; $out = Join-Path $TestDrive 'isolated.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg -ManifestXml (New-IsolationManifest -App $apps -Capabilities $script:Rft -Extensions $packageExt) -Executable 'App\A.exe' -Files $files
        Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
        if (Test-Path -LiteralPath $out) { Remove-Item -LiteralPath $out }

        Add-MsixAppIsolation -PackagePath $pkg -OutputPath $out -SkipSigning @With 6>$null

        [xml]$m = Get-MsixManifest -Path $out
        @($m.SelectNodes("//*[local-name()='Extension']")).Count | Should -Be $Kept
        (Get-CapabilityName $m) -contains 'runFullTrust' | Should -Be $Rft
        $status = @(Test-MsixIsolation -PackagePath $out)[0]
        $status.WouldIsolate | Should -BeTrue
        $status.Mode | Should -Be $(if ($With.Mode) { $With.Mode } else { 'AppContainer' })
    }

    It 'Invoke-MsixPipeline and AutoFix give the same manifest as Add-MsixAppIsolation (<Mode>)' -ForEach @(@{ Mode = 'AppContainer' }, @{ Mode = 'AppSilo' }) {
        # In an AppContainer the COM server is one of another app, and one on
        # package level: those are not in the way.
        $extensions = $script:Ext.Alias + $script:Ext.Task
        $ofB, $ofPackage = if ($Mode -eq 'AppContainer') { $script:Ext.ComServer, $script:Ext.PackageCom }
        else { $extensions += $script:Ext.ComServer + $script:Ext.Menu }
        $pkg = Join-Path $TestDrive 'ways.msix'
        $fx  = New-MsixTestFixture -OutputPath $pkg -ManifestXml (New-IsolationManifest -App "A|$script:FullTrust|$extensions", "B|$script:FullTrust|$ofB" -Capabilities $script:Rft -Extensions $ofPackage) -Executable 'App\A.exe' -Files @(@{ Path = 'App\B.exe'; Content = 'MZ' }, @{ Path = 'App\ext.dll'; Content = 'MZ' })
        Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
        $finding = [pscustomobject]@{ Category = 'IsolationBlockedByComServer'; Severity = 'Info'; Symptom = '.'; Recommendation = '.'; Evidence = '.'; AppId = $null }
        $report  = [pscustomobject]@{ PackagePath = $pkg; Findings = @($finding); SuggestedFixups = @() }

        $manifests = foreach ($way in 'cmdlet', 'pipeline', 'autofix') {
            $out = Join-Path $TestDrive "ways-$Mode-$way.msix"
            $null = switch ($way) {
                'cmdlet'   { Add-MsixAppIsolation -PackagePath $pkg -OutputPath $out -Mode $Mode -AppId A -Capabilities @() -SkipSigning 6>&1 }
                'pipeline' { Invoke-MsixPipeline -PackagePath $pkg -OutputPath $out -Config @{ AppIsolation = @{ Mode = $Mode; AppId = 'A'; Capabilities = @() }; Signing = @{ Skip = $true } } 6>&1 }
                'autofix'  { Invoke-MsixAutoFixFromAnalysis -Report $report -OutputPath $out -AddAppIsolation -IsolationMode $Mode -IsolationAppId A -IsolationCapabilities @() -SkipSigning 6>&1 }
            }
            (Get-MsixManifest -Path $out).OuterXml
        }
        $manifests[0] | Should -Match 'Windows.PartialTrustApplication'
        $manifests[1] | Should -Be $manifests[0]
        $manifests[2] | Should -Be $manifests[0]
    }
}

Describe 'What stands in the way of isolation, in the report and in AutoFix' -Tag 'Integration' {

    BeforeAll {
        $script:ToolingAvailable = Test-MsixFixtureToolingAvailable
        function script:New-ObstaclePackage {
            param([string]$Name, [string[]]$App, [string]$Extensions, [string]$PsfFixup, [string]$Capabilities = $script:Rft)
            $files = @(foreach ($f in 'A.exe', 'B.exe', 'other.exe', 'ext.dll') { @{ Path = "App\$f"; Content = 'MZ' } })
            if ($PsfFixup) {
                $files += @{ Path = 'PsfLauncher64.exe'; Content = 'MZ' }
                $files += @{ Path = 'config.json'; Content = (@{ applications = @(@{ id = 'A'; executable = 'App\A.exe' }); processes = @(@{ executable = '^A$'; fixups = @(@{ dll = $PsfFixup }) }) } | ConvertTo-Json -Depth 9) }
            }
            $manifest = New-IsolationManifest -App $App -Capabilities $Capabilities -Extensions $Extensions
            if ($PsfFixup) { $manifest = $manifest.Replace('Executable="App\A.exe"', 'Executable="PsfLauncher64.exe"') }
            $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive "$Name.msix") -ManifestXml $manifest -Executable 'App\unused.exe' -Files $files
            Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
            return $fx.PackagePath
        }
    }
    BeforeEach { if (-not $script:ToolingAvailable) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It 'the report names the app that has the COM server, not one on package level' {
        $pkg = New-ObstaclePackage -Name 'com' -App "A|$script:FullTrust", "B|$script:FullTrust|$($script:Ext.ComServer)" -Extensions $script:Ext.PackageCom
        $found = @(Get-MsixStaticAnalysis -PackagePath $pkg 6>$null | Where-Object Category -like 'Isolation*')
        $found.Category | Should -Be @('IsolationBlockedByComServer')
        $found.AppId    | Should -Be 'B'
    }

    It 'the report names the file redirection of PSF, not another fixup' {
        foreach ($fixup in 'FileRedirectionFixup.dll', 'MFRFixup64.dll', 'EnvVarFixup.dll') {
            $pkg = New-ObstaclePackage -Name $fixup -App "A|$script:FullTrust" -PsfFixup $fixup
            $categories = @(Get-MsixStaticAnalysis -PackagePath $pkg 6>$null).Category
            $categories | Should -Contain 'PSF'
            ($categories -contains 'IsolationLosesFileRedirection') | Should -Be ($fixup -ne 'EnvVarFixup.dll') -Because $fixup
        }
    }

    It 'AutoFix finds it before the first stage runs, and only for the app that it isolates' {
        $pkg = New-ObstaclePackage -Name 'share' -App "A|$script:FullTrust|$($script:Ext.Share)$($script:Ext.ComServer)$($script:Ext.Toast)", "B|$script:FullTrust"
        $uwp = New-ObstaclePackage -Name 'uwp' -App "A|$script:FullTrust", "B|EntryPoint=`"My.UwpApp`"|$($script:Ext.Share)"
        foreach ($case in @(
                @{ With = @{ RemoveComServerForIsolation = $true }; Said = 'have windows\.shareTarget\. Use -IsolationMode AppSilo to keep it\.' }
                @{ With = @{};                                      Said = 'have windows\.comServer, windows\.shareTarget, windows\.toastNotificationActivation\..*-RemoveComServerForIsolation' }
                @{ With = @{ IsolationAppId = 'B' } }
                @{ With = @{ IsolationMode = 'AppSilo' } }
                @{ With = @{}; Package = $uwp }
            )) {
            $with = $case.With
            $report = [pscustomobject]@{ PackagePath = $(if ($case.Package) { $case.Package } else { $pkg }); Findings = @(); SuggestedFixups = @() }
            $out = Invoke-MsixAutoFixFromAnalysis -Report $report -DryRun -AddAppIsolation @with 6>&1
            $log = $out | Out-String -Width 4096
            $planned = ($out | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] }).Plan.Stage
            if ($case.Said) { $log | Should -Match $case.Said; $planned | Should -BeNullOrEmpty } else { $planned | Should -Be @('AddAppIsolation') }
        }
    }

    It 'a certificate does not go into a package that Windows would then refuse' {
        $plain  = New-ObstaclePackage -Name 'plain' -App "A|$script:AppSilo" -Capabilities '<Capability Name="internetClient" />'
        $prompt = New-ObstaclePackage -Name 'prompt' -App "A|$script:AppSilo" -Capabilities $script:Prompt
        $cert   = @{ CertificatePath = 'App\ext.dll'; StoreName = 'TrustedPeople'; SkipSigning = $true }
        { Add-MsixPackageCertificate -PackagePath $plain @cert 6>$null }  | Should -Not -Throw
        { Add-MsixPackageCertificate -PackagePath $prompt @cert 6>$null } | Should -Throw '*isolatedWin32-promptForAccess*Remove-MsixAppIsolation*'
    }
}
