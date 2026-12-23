BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force

    $script:SampleXml = @'
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
         IgnorableNamespaces="">
  <Identity Name="X" Publisher="CN=X" Version="1.0.0.0" />
  <Properties>
    <DisplayName>X</DisplayName>
    <PublisherDisplayName>X</PublisherDisplayName>
    <Logo>Assets\Logo.png</Logo>
  </Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.22621.0" /></Dependencies>
  <Applications><Application Id="A" Executable="a.exe" /></Applications>
</Package>
'@
}

AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

Describe 'Set-MsixRegistryWriteVirtualization -ExcludedKeys (selective passthrough)' -Tag 'Manifest' {

    BeforeAll {
        $script:File = Join-Path -Path $TestDrive -ChildPath 'AppxManifest.xml'

        # Every <virtualization:RegistryWriteVirtualization> in the manifest.
        function script:Get-KeyList {
            $uri = Get-MsixManifestNamespaceUri -Prefix 'virtualization'
            [xml]$m = Get-MsixManifest -Path $script:File
            $m.SelectNodes("//*[local-name()='RegistryWriteVirtualization' and namespace-uri()='$uri']")
        }
        function script:Set-Key {
            param([string[]]$Key)
            Set-MsixRegistryWriteVirtualization -PackagePath 'C:\nope.msix' -ExcludedKeys $Key -SkipSigning 6>$null
        }
    }

    BeforeEach {
        [IO.File]::WriteAllText($script:File, $script:SampleXml, [Text.UTF8Encoding]::new($true))
        # Stand-in for unpack/mutate/repack: one load-transform-save of the file.
        Mock -ModuleName MSIX _MsixMutateManifest {
            [xml]$m = Get-MsixManifest -Path $script:File
            $m = Invoke-MsixManifestTransform -Manifest $m -Transform $Mutate
            Save-MsixManifest -Manifest $m -Path $script:File
        }
    }

    It 'Exposes -ExcludedKeys parameter of type [string[]]' {
        $cmd = Get-Command Set-MsixRegistryWriteVirtualization -Module MSIX
        $p   = $cmd.Parameters['ExcludedKeys']
        $p | Should -Not -BeNullOrEmpty
        $p.ParameterType.FullName | Should -Be 'System.String[]'
    }

    It 'Throws on HKLM entries with a clear message' {
        { Set-Key 'HKEY_LOCAL_MACHINE\SOFTWARE\Contoso' } | Should -Throw '*may only contain HKEY_CURRENT_USER*'
    }

    It 'Throws on an empty/whitespace entry' {
        { Set-Key 'HKEY_CURRENT_USER\SOFTWARE\Good', '   ' } | Should -Throw '*may not be empty or whitespace*'
    }

    It 'writes each key as the text of its element, under <Properties>' {
        # The schema has no attributes on ExcludedKey. The key used to be in a
        # Key attribute, with no text.
        Set-Key 'HKEY_CURRENT_USER\SOFTWARE\Contoso & Co', 'HKEY_CURRENT_USER\SOFTWARE\Other'

        $list = @(Get-KeyList)
        $list.Count                     | Should -Be 1
        $list[0].ParentNode.LocalName   | Should -Be 'Properties'
        $list[0].ChildNodes.Count       | Should -Be 1
        $list[0].FirstChild.LocalName   | Should -Be 'ExcludedKeys'
        $keys = @($list[0].FirstChild.ChildNodes)
        $keys.LocalName                 | Should -Be @('ExcludedKey', 'ExcludedKey')
        $keys.InnerText                 | Should -Be @('HKEY_CURRENT_USER\SOFTWARE\Contoso & Co', 'HKEY_CURRENT_USER\SOFTWARE\Other')
        @($keys.Attributes)             | Should -BeNullOrEmpty
    }

    It 'tests the package on Windows 11, as Windows ignores the list otherwise: <Before>, <Count> key(s) -> <After>' -ForEach @(
        # Measured on build 26100. With 10.0.19041.0 the app wrote every key in the real HKCU.
        @{ Before = '10.0.19041.0'; Key = @('HKEY_CURRENT_USER\SOFTWARE\Contoso'); Count = 1; After = '10.0.20348.0' }
        @{ Before = '10.0.22621.0'; Key = @('HKEY_CURRENT_USER\SOFTWARE\Contoso'); Count = 1; After = '10.0.22621.0' }
        @{ Before = '10.0.17763.0'; Key = @();                                     Count = 0; After = '10.0.19041.0' }
    ) {
        [IO.File]::WriteAllText($script:File, $script:SampleXml.Replace('10.0.22621.0', $Before), [Text.UTF8Encoding]::new($true))
        Set-Key $Key
        (Get-MsixManifest -Path $script:File).Package.Dependencies.TargetDeviceFamily.MaxVersionTested | Should -Be $After
    }

    It 'Deduplicates case-insensitively' {
        Set-Key 'HKEY_CURRENT_USER\SOFTWARE\Contoso', 'hkey_current_user\software\contoso', 'HKEY_CURRENT_USER\SOFTWARE\Other'
        @((Get-KeyList).FirstChild.ChildNodes).InnerText | Should -Be @('HKEY_CURRENT_USER\SOFTWARE\Contoso', 'HKEY_CURRENT_USER\SOFTWARE\Other')
    }

    It 'a second run replaces the list, also one in the old form' {
        Set-Key 'HKEY_CURRENT_USER\SOFTWARE\Contoso', 'HKEY_CURRENT_USER\SOFTWARE\Contoso\v2'
        $old = [IO.File]::ReadAllText($script:File) -replace '<virtualization:ExcludedKey>([^<]+)</virtualization:ExcludedKey>', '<virtualization:ExcludedKey Key="$1" />'
        $old | Should -Match 'ExcludedKey Key='
        [IO.File]::WriteAllText($script:File, $old, [Text.UTF8Encoding]::new($true))

        Set-Key 'HKEY_CURRENT_USER\SOFTWARE\Contoso', 'HKEY_CURRENT_USER\SOFTWARE\Contoso\v2'
        $list = @(Get-KeyList)
        $list.Count | Should -Be 1
        @($list[0].FirstChild.ChildNodes).InnerText | Should -Be @('HKEY_CURRENT_USER\SOFTWARE\Contoso', 'HKEY_CURRENT_USER\SOFTWARE\Contoso\v2')
        [IO.File]::ReadAllText($script:File) | Should -Not -Match 'ExcludedKey Key='
    }
}
