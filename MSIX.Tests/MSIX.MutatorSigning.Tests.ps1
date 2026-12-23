BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
    $script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
    $script:Password = [System.Net.NetworkCredential]::new('', 'test').SecurePassword
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# Signing at the end of a package change
# -----------------------------------------------------------------------------
# Every mutator passed '-Pfx $Pfx' on to Invoke-MsixSigning, which refuses an
# empty -Pfx: without a PFX file the change failed after all its work, and a
# certificate from the store could never be used.
# =============================================================================

Describe 'Mutators sign with a PFX file or with a certificate from the store' -Tag 'Signing' {

    BeforeEach { Mock -ModuleName MSIX Invoke-MsixSigning { } }

    It 'without -Pfx the signer picks the certificate' {
        & (Get-Module MSIX) { _MsixSignPackage -PackagePath 'C:\nope.msix' }
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly -ParameterFilter {
            $PackagePath -eq 'C:\nope.msix' -and -not $PSBoundParameters.ContainsKey('Pfx') -and -not $PSBoundParameters.ContainsKey('PfxPassword')
        }
    }

    It 'with -Pfx both the file and its password are passed on' {
        & (Get-Module MSIX) { param($pw) _MsixSignPackage -PackagePath 'C:\nope.msix' -Pfx 'C:\cert.pfx' -PfxPassword $pw } $script:Password
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly -ParameterFilter {
            $Pfx -eq 'C:\cert.pfx' -and $PfxPassword -is [securestring]
        }
    }

    It 'a password without -Pfx is an error, not a silent switch to another certificate' {
        { & (Get-Module MSIX) { param($pw) _MsixSignPackage -PackagePath 'C:\nope.msix' -PfxPassword $pw } $script:Password } |
            Should -Throw '*-Pfx*'
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 0 -Exactly
    }

    It 'a mutator without -Pfx and without -SkipSigning finishes' {
        if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.'; return }
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'app.msix')
        { Set-MsixFileSystemWriteVirtualization -PackagePath $fx.PackagePath -Confirm:$false 6>$null } | Should -Not -Throw
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly
        (Get-MsixManifest -Path $fx.PackagePath).OuterXml | Should -Match 'FileSystemWriteVirtualization'
    }

    It 'with nothing to change, only the copy at -OutputPath is signed' {
        if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.'; return }
        $fx  = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'same.msix')
        $out = Join-Path $TestDrive 'copy.msix'
        Remove-MsixPsf -PackagePath $fx.PackagePath -OutputPath $out -Pfx 'C:\cert.pfx' -PfxPassword $script:Password -Confirm:$false 6>$null
        $out | Should -Exist
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly -ParameterFilter { $Pfx -eq 'C:\cert.pfx' -and $PackagePath -like '*\msix-copy-*' }
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly
        # Without -OutputPath there is nothing to sign: the package stays as it is.
        Remove-MsixPsf -PackagePath $fx.PackagePath -Pfx 'C:\cert.pfx' -PfxPassword $script:Password -Confirm:$false 6>$null
        Should -Invoke -ModuleName MSIX Invoke-MsixSigning -Times 1 -Exactly
    }

    It 'no mutator calls Invoke-MsixSigning with its own -Pfx' {
        # The one place that knows how to pass the certificate on.
        $direct = foreach ($file in Get-ChildItem -Path (Join-Path $PSScriptRoot '..') -Filter 'MSIX.*.ps1' -File | Where-Object Name -ne 'MSIX.Signing.ps1') {
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$null)
            $calls = $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] -and $n.GetCommandName() -eq 'Invoke-MsixSigning' }, $true)
            foreach ($call in $calls) {
                if ($call.Extent.Text -match '-Pfx\s+\$Pfx\b') { "$($file.Name):$($call.Extent.StartLineNumber)" }
            }
        }
        $direct | Should -BeNullOrEmpty
    }
}

# =============================================================================
# Which certificate from the store
# -----------------------------------------------------------------------------
# Windows only accepts the certificate that has the package's Publisher as its
# subject. 'signtool /a' takes the one that is valid longest, whatever its
# subject, so with several certificates in the store signing failed.
# =============================================================================

Describe 'Without -Pfx the certificate of the package''s publisher signs' -Tag 'Signing' {

    BeforeAll {
        # Certificates made in memory: the store itself stays as it is.
        function New-MemoryCertificate {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper.')]
            param([string]$Subject, [int]$FromDay = -1, [int]$ToDay = 30)
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new($Subject, $rsa,
                [System.Security.Cryptography.HashAlgorithmName]::SHA256, [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
            $request.CreateSelfSigned([DateTimeOffset]::Now.AddDays($FromDay), [DateTimeOffset]::Now.AddDays($ToDay))
        }
        # A package as far as reading its Publisher goes: a zip with a manifest.
        function New-ManifestZip {
            [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Test helper.')]
            param([string]$Name, [string]$Publisher, [string]$Entry = 'AppxManifest.xml')
            Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
            $path = Join-Path -Path $TestDrive -ChildPath $Name
            $zip = [System.IO.Compression.ZipFile]::Open($path, 'Create')
            try {
                $writer = [System.IO.StreamWriter]::new($zip.CreateEntry($Entry).Open())
                $writer.Write("<Package xmlns=`"http://schemas.microsoft.com/appx/manifest/foundation/windows10`"><Identity Name=`"T`" Publisher=`"$([Security.SecurityElement]::Escape($Publisher))`" Version=`"1.0.0.0`"/></Package>")
                $writer.Dispose()
            } finally { $zip.Dispose() }
            $path
        }
        $script:Mine   = New-MemoryCertificate -Subject 'CN="Contoso, Ltd.", O=Contoso' -ToDay 10
        $script:Later  = New-MemoryCertificate -Subject 'CN="Contoso, Ltd.", O=Contoso' -ToDay 20
        $script:Old    = New-MemoryCertificate -Subject 'CN="Contoso, Ltd.", O=Contoso' -FromDay -9 -ToDay -2
        $script:Coming = New-MemoryCertificate -Subject 'CN="Contoso, Ltd.", O=Contoso' -FromDay 2 -ToDay 90
        $script:Other  = New-MemoryCertificate -Subject 'CN=Somebody Else' -ToDay 900
        # The same name, written without the space behind the comma.
        $script:Package = New-ManifestZip -Name 'app.msix' -Publisher 'CN="Contoso, Ltd.",O=Contoso'
    }

    BeforeEach {
        $script:User = @(); $script:Machine = @()
        # What signtool gets between the digest and the file.
        function Get-CertificateArgument([string]$Path) {
            Mock -ModuleName MSIX Get-MsixToolsRoot { 'C:\tools' }
            Mock -ModuleName MSIX _MsixGetStoreCertificate { if ($Location -eq 'CurrentUser') { $script:User } else { $script:Machine } }
            Mock -ModuleName MSIX Invoke-MsixProcess { $script:Sent = $ArgumentList; [pscustomobject]@{ ExitCode = 0; StdOut = 'ok'; StdErr = '' } }
            Invoke-MsixSigning -PackagePath $Path 3>$null 6>$null
            $script:Sent[-1] | Should -Be $Path
            $script:Sent[8..($script:Sent.Count - 2)]
        }
    }

    It 'the publisher''s own, not the one that is valid longest' {
        $script:User = $script:Other, $script:Mine
        Get-CertificateArgument -Path $script:Package | Should -Be '/sha1', $script:Mine.Thumbprint
    }

    It 'of several from the publisher the one that is valid now, and longest' {
        $script:User = $script:Old, $script:Mine, $script:Later, $script:Coming
        Get-CertificateArgument -Path $script:Package | Should -Be '/sha1', $script:Later.Thumbprint
    }

    It 'from the machine store when the user has none' {
        $script:User = $script:Other
        $script:Machine = $script:Mine
        Get-CertificateArgument -Path $script:Package | Should -Be '/sm', '/sha1', $script:Mine.Thumbprint
    }

    It 'for a bundle too' {
        $script:User = $script:Other, $script:Mine
        $bundle = New-ManifestZip -Name 'app.msixbundle' -Publisher $script:Mine.Subject -Entry 'AppxMetadata/AppxBundleManifest.xml'
        Get-CertificateArgument -Path $bundle | Should -Be '/sha1', $script:Mine.Thumbprint
    }

    It 'and without one signtool chooses, after a warning that names the publisher' {
        $script:User = $script:Other, $script:Old
        Mock -ModuleName MSIX Write-MsixLog { }
        Get-CertificateArgument -Path $script:Package | Should -Be '/a'
        Should -Invoke -ModuleName MSIX Write-MsixLog -Times 1 -Exactly -ParameterFilter { $Level -eq 'Warning' -and $Message -match 'Contoso, Ltd\.' }
    }

    It 'signs a real package with a real certificate from the store' -Tag 'Integration' {
        if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.'; return }
        # A name of its own: another test run can use the same store at this moment.
        $publisher = "CN=MSIX Store Test $([guid]::NewGuid().ToString('N').Substring(0, 8)), O=Contoso"
        $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'store.msix') -Publisher $publisher
        # The real signtool, without the timestamp: that needs the internet.
        $script:Run = & (Get-Module MSIX) { ${function:Invoke-MsixProcess} }
        Mock -ModuleName MSIX Invoke-MsixProcess { & $script:Run -FilePath $FilePath -ArgumentList $ArgumentList }
        Mock -ModuleName MSIX Invoke-MsixProcess -ParameterFilter { $ArgumentList -contains '/tr' } {
            & $script:Run -FilePath $FilePath -ArgumentList ($ArgumentList[0, 1] + $ArgumentList[6..($ArgumentList.Count - 1)])
        }
        $made = @()
        try {
            $made += New-SelfSignedCertificate -Type CodeSigningCert -Subject $publisher -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddDays(2)
            $made += New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=MSIX Store Test Other' -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(40)
            Set-MsixFileSystemWriteVirtualization -PackagePath $fx.PackagePath -Confirm:$false 6>$null
            (Get-AuthenticodeSignature -LiteralPath $fx.PackagePath).SignerCertificate.Thumbprint | Should -Be $made[0].Thumbprint
        } finally {
            foreach ($cert in $made) { Remove-Item -LiteralPath "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey -Force -ErrorAction SilentlyContinue }
        }
    }
}

# =============================================================================
# When signtool fails
# -----------------------------------------------------------------------------
# One request that the timestamp server missed made the whole change fail. And
# the message held no more than "An unexpected internal error has occurred":
# signtool gives the reason as a code in its other output.
# =============================================================================

Describe 'Invoke-MsixSigning when signtool fails' -Tag 'Signing' {

    BeforeEach {
        $script:File = Join-Path $TestDrive 'any.msix'
        Set-Content -LiteralPath $script:File -Value 'x'
        $script:Runs = 0
        Mock -ModuleName MSIX Get-MsixToolsRoot { 'C:\tools' }
        Mock -ModuleName MSIX _MsixGetStoreSigningArgument { '/a' }
        Mock -ModuleName MSIX Write-MsixLog { }
        Mock -ModuleName MSIX Start-Sleep { }
        Mock -ModuleName MSIX Invoke-MsixProcess {
            $script:Runs++
            if ($script:Runs -gt $script:Failures) { return [pscustomobject]@{ ExitCode = 0; StdOut = 'ok'; StdErr = '' } }
            [pscustomobject]@{ ExitCode = 1; StdOut = $script:Out; StdErr = $script:Err }
        }
    }

    It 'signs again when the timestamp server missed a request (<Name>)' -ForEach @(
        @{ Name = 'SignTool';       With = @{} }
        @{ Name = 'TrustedSigning'; With = @{ TrustedSigningAccount = 'a'; TrustedSigningProfile = 'p'; TrustedSigningEndpoint = 'https://e' } }
    ) {
        if ($Name -eq 'TrustedSigning') { $With.TrustedSigningClientDll = $script:File }
        $script:Failures = 1; $script:Out = 'Number of errors: 1'
        $script:Err = "SignTool Error: The specified timestamp server either could not be reached or`r`nreturned an invalid response."
        { Invoke-MsixSigning -PackagePath $script:File @With } | Should -Not -Throw
        $script:Runs | Should -Be 2
    }

    It 'gives up when the timestamp server never answers' {
        $script:Failures = 9; $script:Out = ''
        $script:Err = 'SignTool Error: The specified timestamp server either could not be reached or returned an invalid response.'
        { Invoke-MsixSigning -PackagePath $script:File } | Should -Throw '*signtool failed (exit 1)*timestamp server*'
        $script:Runs | Should -Be 3
    }

    It 'tries once for any other failure and says what <Code> means' -ForEach @(
        @{ Code = '0x8007000b'; Number = -2147024885; Reason = 'Publisher' }
        @{ Code = '0x800708ca'; Number = -2147022646; Reason = 'network' }
    ) {
        $script:Failures = 9
        $script:Out = "Done Adding Additional Store`r`nError information: `"Error: SignerSign() failed.`" ($Number/$Code)"
        $script:Err = 'SignTool Error: An unexpected internal error has occurred.'
        { Invoke-MsixSigning -PackagePath $script:File } | Should -Throw "*unexpected internal error*$Code*$Reason*"
        $script:Runs | Should -Be 1
    }
}

# =============================================================================
# A preview leaves nothing behind
# -----------------------------------------------------------------------------
# The clean-up of the unpacked package honoured -WhatIf too, so every preview
# left a full copy of the package in TEMP.
# =============================================================================

Describe 'A -WhatIf run leaves no files in TEMP' -Tag 'WhatIf' {

    BeforeAll {
        if ($script:HaveMakeAppx) {
            $script:OldTemp = $env:TEMP, $env:TMP
            $fx = New-MsixTestFixture -OutputPath (Join-Path $TestDrive 'whatif.msix') -Files @(
                @{ Path = 'VFS\ProgramFilesX64\App\unins000.exe';   Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = 'VFS\ProgramFilesX64\App\updater.exe';    Bytes = [byte[]](0x4D, 0x5A) }
                @{ Path = 'VFS\Common Desktop\App.lnk';             Bytes = [byte[]](1, 2) }
            )
            $script:Pkg = $fx.PackagePath
            $script:Hash = (Get-FileHash -LiteralPath $script:Pkg).Hash
            $env:TEMP = $env:TMP = (New-Item -ItemType Directory -Path (Join-Path $TestDrive 'scratch')).FullName
        }
    }
    AfterAll { if ($script:OldTemp) { $env:TEMP, $env:TMP = $script:OldTemp } }
    BeforeEach { if (-not $script:HaveMakeAppx) { Set-ItResult -Skipped -Because 'MakeAppx not available.' } }

    It '<Command>' -ForEach @(
        @{ Command = 'Remove-MsixUninstallerArtifact' }
        @{ Command = 'Remove-MsixUpdaterArtifact' }
        @{ Command = 'Remove-MsixDesktopShortcut' }
        @{ Command = 'Set-MsixFileSystemWriteVirtualization' }
        @{ Command = 'Update-MsixPackageVersion'; With = @{ Component = 'Build' } }
        @{ Command = 'Add-MsixCapability';        With = @{ Names = 'internetClient' } }
        @{ Command = 'Import-MsixSparseShellExtension' }
    ) {
        if (-not $With) { $With = @{} }
        $null = & $Command -PackagePath $script:Pkg -SkipSigning -WhatIf @With 6>$null
        Get-ChildItem -LiteralPath $env:TEMP -Force | Select-Object -ExpandProperty Name | Should -BeNullOrEmpty
        (Get-FileHash -LiteralPath $script:Pkg).Hash | Should -Be $script:Hash
    }
}
