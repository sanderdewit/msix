BeforeAll {
    Import-Module -Name (Resolve-Path -Path (Join-Path -Path $PSScriptRoot -ChildPath '..\MSIX.psd1')) -Force
    . (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
}
AfterAll { Remove-Module MSIX -ErrorAction SilentlyContinue }

# =============================================================================
# SignerSignEx backend (#17 / #126): in-process certificate handling so local
# PFX signing never puts the password (or PFX path) on a process command line.
# The explicit -Signer must win over the SignToolPfx parameter-set inference
# (fail-closed contract, #77).
# =============================================================================

Describe 'SignerSignEx backend (#17 / #126 / #77)' -Tag 'Signing' {

    It 'is an accepted value of -Signer' {
        $signerParam = (Get-Command Invoke-MsixSigning).Parameters['Signer']
        $validate = $signerParam.Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] }
        $validate.ValidValues | Should -Contain 'SignerSignEx'
    }

    It 'requires a PFX (its purpose is safe local PFX signing)' {
        $pkg = Join-Path -Path $TestDrive -ChildPath 'nopfx.msix'
        Set-Content -LiteralPath $pkg -Value 'stub' -Encoding ascii
        { Invoke-MsixSigning -PackagePath $pkg -Signer SignerSignEx } |
            Should -Throw -ExpectedMessage '*requires -Pfx*'
    }

    It 'passes only the thumbprint to signtool — never the PFX path or password (#17)' {
        # Real self-signed PFX so the in-process X509Certificate2 load succeeds;
        # signtool itself is mocked so we can inspect the argument list.
        $work = Join-Path -Path $TestDrive -ChildPath 'ss'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SignerSignExTest' `
                    -CertStoreLocation Cert:\CurrentUser\My
        $thumb = $cert.Thumbprint
        $pfx = Join-Path $work 'c.pfx'
        $pw  = [System.Security.SecureString]::new(); 'p'.ToCharArray() | ForEach-Object { $pw.AppendChar($_) }; $pw.MakeReadOnly()
        Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pw | Out-Null
        Remove-MsixTestCertificate $thumb

        Mock -ModuleName MSIX Get-MsixToolsRoot { $work }
        Mock -ModuleName MSIX Invoke-MsixProcess { [pscustomobject]@{ ExitCode = 0; StdOut = 'ok'; StdErr = '' } }

        $pkg = Join-Path $work 'p.msix'
        Set-Content -LiteralPath $pkg -Value 'stub' -Encoding ascii
        try {
            Invoke-MsixSigning -PackagePath $pkg -Signer SignerSignEx -Pfx $pfx -PfxPassword $pw
        } finally {
            # Belt-and-suspenders: ensure the temp store entry is gone.
            Remove-MsixTestCertificate $thumb
        }

        Should -Invoke -ModuleName MSIX Invoke-MsixProcess -Times 1 -ParameterFilter {
            # thumbprint present via /sha1; PFX path and password absent.
            ($ArgumentList -contains '/sha1') -and
            ($ArgumentList -contains $thumb) -and
            (-not ($ArgumentList -contains $pfx)) -and
            (-not ($ArgumentList -contains '/f')) -and
            (-not ($ArgumentList -contains '/p'))
        }
    }

    It 'explicit -Signer SignerSignEx wins over the SignToolPfx parameter set (#77)' {
        # -Pfx/-PfxPassword bind the SignToolPfx set; the explicit signer must
        # still route to SignerSignEx (thumbprint path), not the SignTool /p path.
        $work = Join-Path -Path $TestDrive -ChildPath 'win'
        New-Item -ItemType Directory -Path $work -Force | Out-Null
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SignerSignExWin' `
                    -CertStoreLocation Cert:\CurrentUser\My
        $thumb = $cert.Thumbprint
        $pfx = Join-Path $work 'c.pfx'
        $pw  = [System.Security.SecureString]::new(); 'p'.ToCharArray() | ForEach-Object { $pw.AppendChar($_) }; $pw.MakeReadOnly()
        Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $pw | Out-Null
        Remove-MsixTestCertificate $thumb

        Mock -ModuleName MSIX Get-MsixToolsRoot { $work }
        Mock -ModuleName MSIX Invoke-MsixProcess { [pscustomobject]@{ ExitCode = 0; StdOut = 'ok'; StdErr = '' } }
        $pkg = Join-Path $work 'p.msix'
        Set-Content -LiteralPath $pkg -Value 'stub' -Encoding ascii
        try {
            Invoke-MsixSigning -PackagePath $pkg -Signer SignerSignEx -Pfx $pfx -PfxPassword $pw
        } finally {
            Remove-MsixTestCertificate $thumb
        }
        Should -Invoke -ModuleName MSIX Invoke-MsixProcess -Times 1 -ParameterFilter {
            ($ArgumentList -contains '/sha1') -and (-not ($ArgumentList -contains '/p'))
        }
    }

    # Integration too: that is the only tag that CI also runs on Windows PowerShell 5.1.
    Context 'what stays in the profile of the user' -Tag 'Integration' {

        BeforeAll {
            function Initialize-SignerCase {
                # A certificate in the store and in a .pfx file, and the arguments to sign with that file.
                param([string]$Name, [hashtable]$Certificate = @{})
                $work = Join-Path -Path $TestDrive -ChildPath $Name
                New-Item -ItemType Directory -Path $work -Force | Out-Null
                $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=SignerSignExCleanup' `
                            -CertStoreLocation Cert:\CurrentUser\My @Certificate
                $pw = [System.Security.SecureString]::new(); 'p'.ToCharArray() | ForEach-Object { $pw.AppendChar($_) }; $pw.MakeReadOnly()
                $sign = @{ PackagePath = Join-Path $work 'p.msix'; Signer = 'SignerSignEx'; Pfx = Join-Path $work 'c.pfx'; PfxPassword = $pw }
                Export-PfxCertificate -Cert $cert -FilePath $sign.Pfx -Password $pw | Out-Null
                Set-Content -LiteralPath $sign.PackagePath -Value 'stub' -Encoding ascii
                [pscustomobject]@{ Thumbprint = $cert.Thumbprint; Folder = $work; Sign = $sign }
            }
        }
        BeforeEach {
            Mock -ModuleName MSIX Get-MsixToolsRoot { $TestDrive }
            Mock -ModuleName MSIX Invoke-MsixProcess {
                # What signtool uses at this moment: the certificate in the store, and the file with its private key.
                $cert = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($script:Case.Thumbprint)"
                $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
                if (-not $key) { $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert) }
                $script:KeyFile = (Get-ChildItem -LiteralPath (Join-Path $env:APPDATA 'Microsoft\Crypto') -Recurse -Force -Filter $key.Key.UniqueName).FullName
                [pscustomobject]@{ ExitCode = 0; StdOut = 'ok'; StdErr = '' }
            }
            $script:KeyFile = $null
        }
        AfterEach { Remove-MsixTestCertificate $script:Case.Thumbprint }

        It 'removes the temporary certificate and its private key after signing: <Kind>' -ForEach @(
            @{ Kind = 'CNG'; Certificate = @{} }
            @{ Kind = 'CAPI'; Certificate = @{ Provider = 'Microsoft Enhanced RSA and AES Cryptographic Provider' } }
            @{ Kind = 'ECDSA'; Certificate = @{ KeyAlgorithm = 'ECDSA_nistP256'; CurveExport = 'CurveName' } }
        ) {
            $script:Case = Initialize-SignerCase -Name $Kind -Certificate $Certificate
            Remove-MsixTestCertificate $script:Case.Thumbprint
            $sign = $script:Case.Sign
            Invoke-MsixSigning @sign
            "Cert:\CurrentUser\My\$($script:Case.Thumbprint)" | Should -Not -Exist
            $script:KeyFile | Should -Not -BeNullOrEmpty -Because 'signtool needs the private key'
            $script:KeyFile | Should -Not -Exist
        }

        It 'leaves a certificate alone that was already in the store' {
            $script:Case = Initialize-SignerCase -Name 'own'
            $sign = $script:Case.Sign
            Invoke-MsixSigning @sign
            $script:KeyFile | Should -Exist
            $own = Get-Item -LiteralPath "Cert:\CurrentUser\My\$($script:Case.Thumbprint)"
            $file = Join-Path $script:Case.Folder 'signed.ps1'
            Set-Content -LiteralPath $file -Value 'Write-Output "probe"' -Encoding ascii
            (Set-AuthenticodeSignature -LiteralPath $file -Certificate $own).SignerCertificate.Thumbprint |
                Should -Be $own.Thumbprint -Because 'its private key is still there'
        }
    }
}
