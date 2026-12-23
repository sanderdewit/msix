function _MsixInvokeSignTool {
    # Runs signtool, and again when the timestamp server gave no answer: such a
    # server misses a request now and then. signtool leaves the file as it was.
    param(
        [Parameter(Mandatory)] [string]$FilePath,
        [Parameter(Mandatory)] [string[]]$ArgumentList
    )
    foreach ($wait in 3, 10, 0) {
        $r = Invoke-MsixProcess -FilePath $FilePath -ArgumentList $ArgumentList
        if ($r.ExitCode -eq 0 -or -not $wait -or "$($r.StdErr)$($r.StdOut)" -notmatch 'timestamp server') { return $r }
        Write-MsixLog -Level Warning -Message "The timestamp server gave no answer. Signing again in $wait seconds."
        Start-Sleep -Seconds $wait
    }
}


function _MsixGetSignToolDetail {
    # Why signtool failed. It may say no more than "unexpected internal error"
    # there, and give the reason as a code in its other output.
    [OutputType([string])]
    param([Parameter(Mandatory)] [psobject]$Result)
    $detail = if ($Result.StdErr) { $Result.StdErr } else { $Result.StdOut }
    if ("$($Result.StdErr)$($Result.StdOut)" -match '/(0x[0-9a-f]{8})\)') {
        $code = $Matches[1]
        $why = switch ($code) {
            '0x8007000b' { ": usually the subject of the certificate is not the Publisher in the package's manifest" }
            '0x800708ca' { ': this PC has no network connection, and signing needs the timestamp server' }
        }
        $detail = "$("$detail".TrimEnd())`nError code $code$why."
    }
    return $detail
}


function Invoke-MsixSigning {
    <#
    .SYNOPSIS
        Signs an MSIX package using one of three signer backends: local
        signtool.exe (default), Azure Trusted Signing, or AzureSignTool
        (Azure Key Vault HSM).

    .DESCRIPTION
        Backends:

          SignTool       (default) — local signtool.exe, with a PFX or
                                       the publisher's certificate from the
                                       certificate store. Suitable for
                                       dev / sandbox / self-signed flows.
                                       WARNING: when -Pfx + -PfxPassword is
                                       used, the password is passed on the
                                       process command line which other
                                       processes can read via WMI. For
                                       production secrets use TrustedSigning
                                       or AzureSignTool.

          TrustedSigning           — signtool /dlib + Azure CodeSigning Dlib
                                       (Azure Trusted Signing service). Account,
                                       profile, and endpoint are written to a
                                       temp JSON metadata file that is deleted
                                       in a finally block. Recommended for
                                       production.

          AzureSignTool            — AzureSignTool.exe targeting an Azure Key
                                       Vault HSM. The module passes no credential
                                       material; AzureSignTool authenticates via
                                       its DefaultAzureCredential chain (managed
                                       identity, az login, VS sign-in, or AZURE_*
                                       env vars the consumer set).

        All backends timestamp with SHA-256.

    .PARAMETER PackagePath
        Path to the .msix file to sign.

    .PARAMETER Pfx
        (SignTool only.) Path to a PFX certificate file. Omit to use the
        certificate in the certificate store (CurrentUser\My, then
        LocalMachine\My) that has the package's Publisher as its subject.

    .PARAMETER PfxPassword
        (SignTool only, required when -Pfx is specified.) SecureString password
        for the PFX file.

    .PARAMETER TrustedSigningAccount
        (TrustedSigning only.) The Azure Trusted Signing CodeSigningAccount name.

    .PARAMETER TrustedSigningProfile
        (TrustedSigning only.) The CertificateProfile name inside the account.

    .PARAMETER TrustedSigningEndpoint
        (TrustedSigning only.) Regional endpoint URL,
        e.g. 'https://eus.codesigning.azure.net'.

    .PARAMETER TrustedSigningClientDll
        (TrustedSigning only.) Path to Azure.CodeSigning.Dlib.dll. When
        omitted, $ToolsRoot\Tools\TrustedSigning\Azure.CodeSigning.Dlib.dll is
        tried; a clear install hint is thrown if neither resolves.

    .PARAMETER KeyVaultUrl
        (AzureSignTool only.) Key Vault URL, e.g. 'https://my-vault.vault.azure.net'.

    .PARAMETER KeyVaultCertificate
        (AzureSignTool only.) Certificate name inside the Key Vault.

    .PARAMETER KeyVaultTenantId
        (AzureSignTool only, optional.) Azure AD tenant id — a non-sensitive
        scoping hint passed through to AzureSignTool.

    .PARAMETER KeyVaultClientId
        (AzureSignTool only, optional.) Client id — a non-sensitive scoping
        hint passed through to AzureSignTool.

        NOTE: this module never handles a raw client secret. AzureSignTool
        authenticates via its DefaultAzureCredential chain — managed identity,
        an existing `az login`, Visual Studio / VS Code sign-in, or AZURE_*
        environment variables that YOU (the consumer) have already set. The
        module deliberately does not put a secret on the command line, nor set
        any AZURE_* environment variable, because it must not tamper with the
        credential context of the session it runs in. For unattended /
        service-principal signing, set AZURE_TENANT_ID / AZURE_CLIENT_ID /
        AZURE_CLIENT_SECRET in your environment before calling, or use a
        managed identity.

    .PARAMETER TimestampUrl
        RFC 3161 timestamp server URL. Defaults to DigiCert.

    .PARAMETER Signer
        Which backend to use: SignTool (default), TrustedSigning,
        AzureSignTool, or SignerSignEx. See top-level description.

        SignerSignEx (issue #17): the safe local-PFX path. The password is used
        only in-process to load the certificate into an ephemeral CurrentUser\My
        store entry; signtool then selects it by thumbprint (public), so the PFX
        password and path never appear on any process command line the way the
        plain SignTool /f /p path exposes them. Requires -Pfx / -PfxPassword.

    .EXAMPLE
        # Local PFX (dev / self-signed)
        $pw = Read-Host -AsSecureString
        Invoke-MsixSigning -PackagePath app.msix -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # The publisher's certificate from the certificate store (no PFX)
        Invoke-MsixSigning -PackagePath app.msix

    .EXAMPLE
        # Azure Trusted Signing (production)
        Invoke-MsixSigning -PackagePath app.msix -Signer TrustedSigning `
            -TrustedSigningAccount  'MyAccount' `
            -TrustedSigningProfile  'MyProfile' `
            -TrustedSigningEndpoint 'https://eus.codesigning.azure.net'

    .EXAMPLE
        # Azure Key Vault via AzureSignTool (managed identity)
        Invoke-MsixSigning -PackagePath app.msix -Signer AzureSignTool `
            -KeyVaultUrl 'https://my-vault.vault.azure.net' `
            -KeyVaultCertificate 'msix-prod'
    #>
    [CmdletBinding(SupportsShouldProcess, DefaultParameterSetName = 'SignTool')]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,

        # -Signer is shared across all sets. ParameterSetName auto-resolves
        # when set-unique parameters (-Pfx, -TrustedSigningAccount,
        # -KeyVaultUrl …) are supplied; otherwise SignTool is the default.
        [Parameter(ParameterSetName = 'SignTool')]
        [Parameter(ParameterSetName = 'SignToolPfx')]
        [Parameter(ParameterSetName = 'TrustedSigning')]
        [Parameter(ParameterSetName = 'AzureSignTool')]
        [ValidateSet('SignTool','TrustedSigning','AzureSignTool','SignerSignEx')]
        [string]$Signer = 'SignTool',

        # --- PFX (SignTool with PFX) ---
        [Parameter(ParameterSetName = 'SignToolPfx', Mandatory)]
        [string]$Pfx,
        [Parameter(ParameterSetName = 'SignToolPfx', Mandatory)]
        [SecureString]$PfxPassword,

        # --- Trusted Signing ---
        [Parameter(ParameterSetName = 'TrustedSigning', Mandatory)]
        [string]$TrustedSigningAccount,
        [Parameter(ParameterSetName = 'TrustedSigning', Mandatory)]
        [string]$TrustedSigningProfile,
        [Parameter(ParameterSetName = 'TrustedSigning', Mandatory)]
        [string]$TrustedSigningEndpoint,
        [Parameter(ParameterSetName = 'TrustedSigning')]
        [string]$TrustedSigningClientDll,

        # --- AzureSignTool ---
        [Parameter(ParameterSetName = 'AzureSignTool', Mandatory)]
        [string]$KeyVaultUrl,
        [Parameter(ParameterSetName = 'AzureSignTool', Mandatory)]
        [string]$KeyVaultCertificate,
        [Parameter(ParameterSetName = 'AzureSignTool')]
        [string]$KeyVaultTenantId,
        [Parameter(ParameterSetName = 'AzureSignTool')]
        [string]$KeyVaultClientId,

        [string]$TimestampUrl = 'http://timestamp.digicert.com'
    )

    # ParameterSetName drives the backend when -Signer is not explicit;
    # -Pfx/-PfxPassword otherwise imply the SignTool PFX path.
    $effectiveSigner = switch ($PSCmdlet.ParameterSetName) {
        'SignToolPfx'    { 'SignTool' }
        'TrustedSigning' { 'TrustedSigning' }
        'AzureSignTool'  { 'AzureSignTool' }
        default          { $Signer }
    }

    # Fail-closed contract (issue #77): an EXPLICIT -Signer always wins over the
    # parameter-set inference. Without this, '-Signer SignerSignEx -Pfx ...'
    # bound the SignToolPfx set and silently entered the SignTool path (with its
    # command-line password exposure) instead of the requested in-process
    # SignerSignEx backend. SignerSignEx needs the PFX, so it coexists with the
    # SignToolPfx set — the explicit choice must therefore be honoured here.
    if ($PSBoundParameters.ContainsKey('Signer')) {
        $effectiveSigner = $Signer
    }

    # Emit security warning before any file I/O so it is always visible even
    # when PackagePath does not yet exist (e.g. -WhatIf / staging scenarios).
    # Uses the real Warning stream so callers can capture it via -WarningVariable.
    if ($effectiveSigner -eq 'SignTool' -and $Pfx) {
        Write-Warning 'SignTool /p exposes the PFX password on the process command line (visible to other processes via WMI). For mission-critical environments, use -Signer TrustedSigning.'
    }

    $toolsRoot = Get-MsixToolsRoot
    $signtool  = _MsixToolPath -Name 'signtool.exe' -Root $toolsRoot
    $fileinfo  = Get-Item -LiteralPath $PackagePath

    Write-MsixLog -Level Info -Message "Signing: $($fileinfo.Name) (backend: $effectiveSigner)"

    switch ($effectiveSigner) {

        # =====================================================================
        # SignTool (local) — current default behaviour
        # =====================================================================
        'SignTool' {
            $sigArgs = if ($Pfx) {

                $cert = Get-Item -LiteralPath $Pfx
                # Decrypt SecureString only at the CLI boundary — never stored in a plain variable
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
                try {
                    $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                    @('sign', '/v', '/tr', $TimestampUrl, '/td', 'sha256', '/fd', 'sha256',
                      '/f', $cert.FullName, '/p', $plain, $fileinfo.FullName)
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                }
            } else {
                @('sign', '/v', '/tr', $TimestampUrl, '/td', 'sha256', '/fd', 'sha256') +
                    @(_MsixGetStoreSigningArgument -PackagePath $PackagePath) + $fileinfo.FullName
            }

            if ($PSCmdlet.ShouldProcess($fileinfo.FullName, 'Sign with signtool')) {
                $r = _MsixInvokeSignTool -FilePath $signtool -ArgumentList $sigArgs
                if ($r.ExitCode -ne 0) {
                    throw "signtool failed (exit $($r.ExitCode)): $(_MsixGetSignToolDetail -Result $r)`nCheck: Microsoft-Windows-AppxPackagingOM event log."
                } else {
                    Write-MsixLog -Level Info -Message "Signed successfully: $($fileinfo.Name)"
                }
            }
        }

        # =====================================================================
        # Azure Trusted Signing — signtool /dlib + Azure.CodeSigning.Dlib.dll
        # =====================================================================
        'TrustedSigning' {
            if (-not $TrustedSigningAccount -or -not $TrustedSigningProfile -or -not $TrustedSigningEndpoint) {
                throw "-Signer TrustedSigning requires -TrustedSigningAccount, -TrustedSigningProfile, and -TrustedSigningEndpoint."
            }
            # Resolve the dlib path: explicit param, then bundled fallback.
            $resolvedDlib = $TrustedSigningClientDll
            if (-not $resolvedDlib) {
                $candidate = Join-Path -Path $toolsRoot -ChildPath 'Tools\TrustedSigning\Azure.CodeSigning.Dlib.dll'
                if (Test-Path -LiteralPath $candidate) { $resolvedDlib = $candidate }
            }
            if (-not $resolvedDlib -or -not (Test-Path -LiteralPath $resolvedDlib)) {
                throw "Azure.CodeSigning.Dlib.dll not found. Pass -TrustedSigningClientDll <path>, or stage it at:`n  $(Join-Path -Path $toolsRoot -ChildPath 'Tools\TrustedSigning\Azure.CodeSigning.Dlib.dll')`nInstall via: dotnet tool install --global TrustedSigning.Client"
            }

            Write-MsixLog -Level Info -Message "TrustedSigning account=$TrustedSigningAccount profile=$TrustedSigningProfile endpoint=$TrustedSigningEndpoint"

            $metadataPath = Join-Path -Path $env:TEMP -ChildPath "ts-metadata-$([guid]::NewGuid().ToString('N').Substring(0,8)).json"
            $metadata = @{
                Endpoint               = $TrustedSigningEndpoint
                CodeSigningAccountName = $TrustedSigningAccount
                CertificateProfileName = $TrustedSigningProfile
            } | ConvertTo-Json -Compress

            try {
                # No BOM: signtool /dmdf hands this to Azure.CodeSigning.Dlib.dll, whose
        # System.Text.Json parser rejects a leading BOM. '-Encoding utf8' wrote
        # one on Windows PowerShell 5.1 (issue #146).
        _MsixWriteUtf8 -Path $metadataPath -Text $metadata -NoNewline

                $sigArgs = @('sign', '/v', '/tr', $TimestampUrl, '/td', 'sha256', '/fd', 'sha256',
                             '/dlib', $resolvedDlib, '/dmdf', $metadataPath, $fileinfo.FullName)

                if ($PSCmdlet.ShouldProcess($fileinfo.FullName, 'Sign with signtool (Trusted Signing)')) {
                    $r = _MsixInvokeSignTool -FilePath $signtool -ArgumentList $sigArgs
                    if ($r.ExitCode -ne 0) {
                        throw "signtool (TrustedSigning) failed (exit $($r.ExitCode)): $(_MsixGetSignToolDetail -Result $r)"
                    } else {
                        Write-MsixLog -Level Info -Message "Signed successfully via Trusted Signing: $($fileinfo.Name)"
                    }
                }
            } finally {
                _MsixRemoveScratch -Path $metadataPath
            }
        }

        # =====================================================================
        # AzureSignTool — Azure Key Vault HSM
        # =====================================================================
        'AzureSignTool' {
            if (-not $KeyVaultUrl -or -not $KeyVaultCertificate) {
                throw "-Signer AzureSignTool requires -KeyVaultUrl and -KeyVaultCertificate."
            }
            $azst = $null
            $cmd  = Get-Command -Name 'AzureSignTool.exe' -ErrorAction SilentlyContinue
            if ($cmd) { $azst = $cmd.Source }
            if (-not $azst) {
                $candidate = Join-Path -Path $toolsRoot -ChildPath 'Tools\AzureSignTool\AzureSignTool.exe'
                if (Test-Path -LiteralPath $candidate) { $azst = $candidate }
            }
            if (-not $azst) {
                throw "AzureSignTool.exe not found in PATH or at $(Join-Path -Path $toolsRoot -ChildPath 'Tools\AzureSignTool\AzureSignTool.exe').`nInstall via: dotnet tool install --global AzureSignTool"
            }

            Write-MsixLog -Level Info -Message "AzureSignTool vault=$KeyVaultUrl cert=$KeyVaultCertificate"

            # SECURITY / library hygiene: this module runs in arbitrary consumer
            # sessions whose Azure auth context we do not own. We therefore pass
            # NO credential material — no secret on the command line (WMI-readable)
            # and no AZURE_* environment variables (which would clobber the
            # consumer's own credential context). AzureSignTool resolves auth via
            # its DefaultAzureCredential chain: managed identity, an existing
            # `az login`, Visual Studio / VS Code sign-in, or AZURE_* env vars the
            # CONSUMER has already set. -KeyVaultTenantId / -KeyVaultClientId are
            # non-sensitive scoping hints and are passed as args when supplied.
            # We deliberately do NOT pass --azure-key-vault-managed-identity:
            # that flag forces MI-only and would defeat the interactive / az-login
            # paths. Passing no auth flag lets AzureSignTool use its full
            # DefaultAzureCredential chain (MI, az login, VS sign-in, consumer env).
            $azArgsBase = @(
                'sign',
                '--timestamp-rfc3161',  $TimestampUrl,
                '--timestamp-digest',   'sha256',
                '--file-digest',        'sha256',
                '--azure-key-vault-url',         $KeyVaultUrl,
                '--azure-key-vault-certificate', $KeyVaultCertificate
            )
            if ($KeyVaultTenantId) { $azArgsBase += @('--azure-key-vault-tenant-id', $KeyVaultTenantId) }
            if ($KeyVaultClientId) { $azArgsBase += @('--azure-key-vault-client-id', $KeyVaultClientId) }
            $azArgsBase += $fileinfo.FullName

            if ($PSCmdlet.ShouldProcess($fileinfo.FullName, 'Sign with AzureSignTool (Key Vault)')) {
                $r = Invoke-MsixProcess -FilePath $azst -ArgumentList $azArgsBase
                if ($r.ExitCode -ne 0) {
                    $detail = if ($r.StdErr) { $r.StdErr } else { $r.StdOut }
                    throw "AzureSignTool failed (exit $($r.ExitCode)): $detail"
                } else {
                    Write-MsixLog -Level Info -Message "Signed successfully via AzureSignTool: $($fileinfo.Name)"
                }
            }
        }

        # =====================================================================
        # SignerSignEx (issue #17 / #126) — in-process certificate handling.
        # Closes the SignTool-PFX weakness: the password is decrypted only to
        # construct an in-memory X509Certificate2 and the private key is loaded
        # into an ephemeral CurrentUser\My store entry; signtool then selects
        # that cert BY THUMBPRINT (public, non-sensitive). Neither the PFX path
        # nor the password ever appears on any process command line, so it can't
        # be read via WMI Win32_Process. The temporary store entry is removed in
        # a finally block.
        #
        # (This realizes issue #17's security goal without the raw
        # mssign32!SignerSignEx2 APPX-SIP P/Invoke, which remains future work —
        # that interop is unvalidatable without a trusted code-signing cert and
        # a subtly-wrong appx signature installs as corrupt.)
        # =====================================================================
        'SignerSignEx' {
            if (-not $Pfx) {
                throw '-Signer SignerSignEx requires -Pfx / -PfxPassword (its purpose is safe local PFX signing). For store/HSM signing use TrustedSigning or AzureSignTool.'
            }
            $cert = $null
            $imported = $null
            try {
                # Decrypt the password ONLY to build the cert; never a plain var
                # on the command line. Exportable+PersistKeySet so signtool can
                # use the private key from the store.
                $flags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]'PersistKeySet, Exportable'
                $cert  = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new(
                    (Resolve-Path -LiteralPath $Pfx).Path, $PfxPassword, $flags)
                if (-not $cert.HasPrivateKey) {
                    throw "The PFX '$Pfx' has no private key; it cannot be used to sign."
                }
                $thumb = $cert.Thumbprint

                $store = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
                $store.Open('ReadWrite')
                try {
                    if (-not $store.Certificates.Find('FindByThumbprint', $thumb, $false).Count) {
                        $store.Add($cert)
                        $imported = $thumb
                    }
                } finally {
                    $store.Close()
                }

                # Only the thumbprint (public) reaches the command line.
                $sigArgs = @('sign', '/v', '/sha1', $thumb,
                             '/tr', $TimestampUrl, '/td', 'sha256', '/fd', 'sha256',
                             $fileinfo.FullName)
                if ($PSCmdlet.ShouldProcess($fileinfo.FullName, 'Sign with in-process certificate (SignerSignEx)')) {
                    $r = _MsixInvokeSignTool -FilePath $signtool -ArgumentList $sigArgs
                    if ($r.ExitCode -ne 0) {
                        throw "signtool (SignerSignEx) failed (exit $($r.ExitCode)): $(_MsixGetSignToolDetail -Result $r)`nCheck: Microsoft-Windows-AppxPackagingOM event log."
                    }
                    Write-MsixLog -Level Info -Message "Signed successfully (SignerSignEx, in-process cert, no password on command line): $($fileinfo.Name)"
                }
            } finally {
                # Remove the ephemeral store entry we added (leave pre-existing
                # certs of the same thumbprint alone).
                if ($imported) {
                    $store2 = [System.Security.Cryptography.X509Certificates.X509Store]::new('My', 'CurrentUser')
                    try {
                        $store2.Open('ReadWrite')
                        foreach ($c in @($store2.Certificates.Find('FindByThumbprint', $imported, $false))) {
                            $store2.Remove($c)
                        }
                    } catch {
                        Write-MsixLog -Level Warning -Message "Could not remove the temporary signing certificate ($imported) from CurrentUser\My: $($_.Exception.Message)"
                    } finally {
                        $store2.Close()
                    }

                    # SECURITY (issue #148): PersistKeySet above is REQUIRED (a
                    # separate signtool.exe process must reach the private key),
                    # but it also writes the key to the user's CNG/CAPI key store
                    # and suppresses deletion on handle release. Removing the
                    # certificate context does NOT remove the key container, so
                    # every run used to deposit a copy of the organisation's
                    # code-signing private key in the roaming profile - usable by
                    # any later process running as that user, and extractable
                    # because the key is also flagged Exportable. Delete it
                    # explicitly here.
                    try {
                        if ($cert -and $cert.HasPrivateKey) {
                            $key = $cert.PrivateKey
                            if ($key -and $key.Key -and $key.Key.GetType().Name -eq 'CngKey') {
                                $key.Key.Delete()
                            } elseif ($key -and $key.PSObject.Properties['CspKeyContainerInfo']) {
                                # Legacy CAPI: re-open with PersistKeyInCsp = $false
                                # so releasing the provider deletes the container.
                                $csp = [System.Security.Cryptography.CspParameters]::new(
                                    $key.CspKeyContainerInfo.ProviderType,
                                    $key.CspKeyContainerInfo.ProviderName,
                                    $key.CspKeyContainerInfo.KeyContainerName)
                                $csp.Flags = [System.Security.Cryptography.CspProviderFlags]::UseExistingKey
                                $rsa = [System.Security.Cryptography.RSACryptoServiceProvider]::new($csp)
                                $rsa.PersistKeyInCsp = $false
                                $rsa.Clear()
                            }
                        }
                    } catch {
                        Write-MsixLog -Level Warning -Message "Could not delete the temporary private-key container for $imported. A copy of the signing key may remain in this user's key store: $($_.Exception.Message)"
                    }
                }
                if ($cert) { $cert.Dispose() }
            }
        }
    }
}

function _MsixGetPackagePublisher {
    # The Publisher in the manifest of a package or a bundle. Nothing for a file
    # that is neither.
    [OutputType([string])]
    param([Parameter(Mandatory)] [string]$PackagePath)
    $file = Get-Item -LiteralPath $PackagePath -ErrorAction SilentlyContinue
    if (-not $file) { return }
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
    $zip = $null
    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($file.FullName)
        $entry = $zip.GetEntry('AppxManifest.xml')
        if (-not $entry) { $entry = $zip.GetEntry('AppxMetadata/AppxBundleManifest.xml') }
        if (-not $entry) { return }
        $reader = [System.IO.StreamReader]::new($entry.Open())
        try { $manifest = _MsixLoadXmlSecure -XmlText $reader.ReadToEnd() } finally { $reader.Dispose() }
        return $manifest.DocumentElement.SelectSingleNode("*[local-name()='Identity']/@Publisher").Value
    } catch {
        Write-MsixLog -Level Debug -Message "No publisher read from $($file.Name): $($_.Exception.Message)"
    } finally {
        if ($zip) { $zip.Dispose() }
    }
}

function _MsixGetStoreCertificate {
    # The code signing certificates with a private key in one of the My stores.
    param([Parameter(Mandatory)] [ValidateSet('CurrentUser', 'LocalMachine')] [string]$Location)
    $codeSigning = '1.3.6.1.5.5.7.3.3'
    Get-ChildItem -Path "Cert:\$Location\My" -ErrorAction SilentlyContinue |
        Where-Object { $_.HasPrivateKey -and @($_.EnhancedKeyUsageList | ForEach-Object { $_.ObjectId }) -contains $codeSigning }
}

function _MsixGetStoreSigningArgument {
    <#
    The signtool arguments that say which certificate from the certificate store
    signs a package.

    Windows accepts one certificate only: the one with the package's Publisher
    as its subject. 'signtool /a' does not look at that. It takes the one that
    is valid longest, so with more than one certificate in the store it mostly
    took the wrong one, and failed with 'An unexpected internal error has
    occurred' (0x8007000B).
    #>
    [OutputType([string[]])]
    param([Parameter(Mandatory)] [string]$PackagePath)

    $publisher = _MsixGetPackagePublisher -PackagePath $PackagePath
    if (-not $publisher) { return '/a' }
    # Compared in the form that Windows writes: a manifest may have other quotes
    # or spaces in the name than the certificate.
    $subject = try { [System.Security.Cryptography.X509Certificates.X500DistinguishedName]::new($publisher).Decode('Reversed') } catch { $publisher }

    $now = Get-Date
    foreach ($location in 'CurrentUser', 'LocalMachine') {
        $cert = _MsixGetStoreCertificate -Location $location |
            Where-Object { $_.SubjectName.Decode('Reversed') -eq $subject -and $_.NotBefore -le $now -and $_.NotAfter -gt $now } |
            Sort-Object -Property NotAfter -Descending | Select-Object -First 1
        if (-not $cert) { continue }
        Write-MsixLog -Level Info -Message "Using certificate $($cert.Thumbprint) from $location\My: $subject"
        if ($location -eq 'LocalMachine') { return '/sm', '/sha1', $cert.Thumbprint }
        return '/sha1', $cert.Thumbprint
    }
    Write-MsixLog -Level Warning -Message "The certificate store has no valid code signing certificate for this package's publisher ($publisher). signtool picks one itself now, and Windows refuses a signature with another subject. Import the certificate, or sign with -Pfx."
    return '/a'
}

function _MsixSignPackage {
    <#
    Signs a package this module has just written: the one place that turns a
    cmdlet's -Pfx / -PfxPassword into an Invoke-MsixSigning call.

    -Pfx is passed on only when it is set. Without it the package is signed with
    its publisher's certificate from the certificate store. Passing the empty
    string on instead made every cmdlet that was called without -Pfx fail after
    the unpack, the edit and the repack.
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSShouldProcess', '',
        Justification = 'ShouldProcess is called by Invoke-MsixSigning, which inherits -WhatIf / -Confirm.')]
    param(
        [Parameter(Mandatory)] [string]$PackagePath,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )
    $signArgs = @{ PackagePath = $PackagePath }
    if ($Pfx) {
        $signArgs['Pfx']         = $Pfx
        $signArgs['PfxPassword'] = $PfxPassword
    } elseif ($PfxPassword) {
        # Most likely an unset variable passed to -Pfx: signing with whatever
        # certificate the store offers would hide that.
        throw '-PfxPassword was given without -Pfx. Pass the .pfx path too, or leave both out to sign with a certificate from the certificate store.'
    }
    Invoke-MsixSigning @signArgs
}


# ===========================================================================
# Self-signed certificate flow (for debug / sandbox)
# ===========================================================================
# Sandbox / dev hosts often need to install an MSIX whose signature is
# missing, expired, or chained to a CA that the sandbox doesn't trust. The
# helpers below let you:
#
#   - Generate a code-signing cert whose Subject matches the manifest's
#     Publisher (this is REQUIRED — MSIX install fails with 0x8007000B if
#     Publisher and Subject don't match exactly).
#   - Sign the package with that cert.
#   - Export the public .cer so the sandbox bootstrap can trust it.
# ===========================================================================

function Test-MsixSignature {
    <#
    .SYNOPSIS
        Reports the signature state of an .msix and whether it needs a
        self-signed cert to install in a clean sandbox.

    .DESCRIPTION
        Returns an object with:
          - Status            (NotSigned / Valid / HashMismatch / NotTrusted / Unknown)
          - SignerSubject
          - Thumbprint
          - NeedsSelfSign     ($true if the sandbox install would fail
                              without trusting a cert ourselves)

    .EXAMPLE
        (Test-MsixSignature -PackagePath app.msix).NeedsSelfSign
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath
    )

    $sig = Get-AuthenticodeSignature -FilePath $PackagePath

    # The sandbox has no trust for the signing CA unless we install it, so
    # anything other than NotSigned/HashMismatch is fine on the host but
    # won't necessarily survive a fresh sandbox without -AutoSign.
    # NotTrusted must be included (issue #153): a package signed by a CA this
    # machine does not trust will NOT install in a clean sandbox, which is
    # precisely the case -AutoSign exists for. Omitting it reported
    # NeedsSelfSign = $false for exactly the package that needs re-signing, even
    # though this function's own documentation lists NotTrusted as returnable.
    $needsSelfSign = $sig.Status -in @(
        'NotSigned', 'NotTrusted', 'HashMismatch', 'Incompatible', 'UnknownError'
    )

    return [pscustomobject]@{
        PackagePath    = $PackagePath
        Status         = $sig.Status
        SignerSubject  = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
        Thumbprint     = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint } else { $null }
        NeedsSelfSign  = $needsSelfSign
    }
}


function New-MsixSelfSignedCertificate {
    <#
    .SYNOPSIS
        Creates a self-signed code-signing certificate whose Subject matches
        the MSIX manifest's Publisher, exports it as PFX + public .cer, and
        returns the paths.

    .DESCRIPTION
        Why the Subject MUST match Publisher: MSIX install fails with
        SignerSign() error 0x8007000B if the Authenticode Subject doesn't
        exactly equal the manifest's Identity.Publisher attribute, character
        for character.

        The PFX is written to a temp folder. The .cer is the public part you
        feed into the sandbox bootstrap to install into LocalMachine\Root +
        TrustedPeople.

        The certificate is made in your own certificate store and removed from
        it again, with its private key, once the files are there. A copy without
        the private key stays in Cert:\CurrentUser\CA, where Windows puts one.
        Use -KeepInStore for a tool that signs with a certificate from the store.

    .PARAMETER PackagePath
        The .msix whose Publisher is read to use as the cert Subject.

    .PARAMETER OutputFolder
        Where to place the cert files. Defaults to a temp folder.

    .PARAMETER FriendlyName
        Cert friendly name. Defaults to 'MSIX Debug Self-Signed'.

    .PARAMETER ValidYears
        Cert validity in years (default 1).

    .PARAMETER KeepInStore
        Leave the certificate and its private key in Cert:\CurrentUser\My.

    .EXAMPLE
        $cert = New-MsixSelfSignedCertificate -PackagePath app.msix
        $cert.PfxPath, $cert.CertPath

    .EXAMPLE
        # Sign the package with it
        $cert = New-MsixSelfSignedCertificate -PackagePath app.msix -OutputFolder C:\lab\cert
        Invoke-MsixSigning -PackagePath app.msix -Pfx $cert.PfxPath -PfxPassword $cert.PfxPassword
    #>
    [CmdletBinding()]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Generates a self-signed dev cert and exports it to files. Idempotent within a temp folder; not a destructive system change.')]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute(
        'PSAvoidUsingConvertToSecureStringWithPlainText', '',
        Justification = 'Ephemeral per-run cryptographically-random GUID used as the PFX password for a throw-away debug cert. Never persisted to disk, never logged, and the PFX file lives in a temp folder for a single sandbox debug session.')]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [string]$OutputFolder,
        [string]$FriendlyName = 'MSIX Debug Self-Signed',
        [int]$ValidYears = 1,
        [switch]$KeepInStore
    )

    [xml]$manifest = Get-MsixManifest -Path $PackagePath
    $subject = $manifest.Package.Identity.Publisher
    if (-not $subject) {
        throw "Could not read Publisher from manifest at $PackagePath"
    }
    Write-MsixLog -Level Info -Message "Generating self-signed cert with Subject = $subject"

    if (-not $OutputFolder) {
        $base         = (Get-Item -LiteralPath $PackagePath).BaseName
        $OutputFolder = Join-Path -Path $env:TEMP -ChildPath "msix-selfsign-$base-$([guid]::NewGuid().ToString('N').Substring(0,8))"
    }
    New-Item -Path $OutputFolder -ItemType Directory -Force | Out-Null

    $pfxPath  = Join-Path -Path $OutputFolder -ChildPath 'debug-cert.pfx'
    $cerPath  = Join-Path -Path $OutputFolder -ChildPath 'debug-cert.cer'
    $pwdPlain = [guid]::NewGuid().ToString('N')    # random per-run password
    $pwdSec   = ConvertTo-SecureString $pwdPlain -AsPlainText -Force
    # Drop the plaintext reference immediately. The SecureString is what we
    # keep; the GUID-derived plaintext is low-value (ephemeral, throw-away
    # cert) but the hygiene principle is identical regardless of value.
    $pwdPlain = $null

    $cert = $null
    try {
        # Windows can only make one in a certificate store.
        $cert = New-SelfSignedCertificate `
            -Type CodeSigningCert `
            -Subject $subject `
            -KeyUsage DigitalSignature `
            -FriendlyName $FriendlyName `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -NotAfter (Get-Date).AddYears($ValidYears) `
            -TextExtension @(
                '2.5.29.37={text}1.3.6.1.5.5.7.3.3',   # EKU: Code Signing
                '2.5.29.19={text}'                     # Basic Constraints: end-entity
            )
        Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $pwdSec | Out-Null
        Export-Certificate    -Cert $cert -FilePath $cerPath                    | Out-Null
    } finally {
        if ($cert -and -not $KeepInStore) {
            # Splatted: CI's check for 5.1 does not know the parameters of the Cert: drive.
            $remove = @{ LiteralPath = "Cert:\CurrentUser\My\$($cert.Thumbprint)"; DeleteKey = $true; Force = $true; Confirm = $false }
            Remove-Item @remove
        }
    }

    Write-MsixLog -Level Info -Message "Cert PFX:  $pfxPath"
    Write-MsixLog -Level Info -Message "Cert CER:  $cerPath"

    return [pscustomobject]@{
        Subject      = $subject
        Thumbprint   = $cert.Thumbprint
        PfxPath      = $pfxPath
        CertPath     = $cerPath
        PfxPassword  = $pwdSec       # SecureString — feed into Invoke-MsixSigning
        OutputFolder = $OutputFolder
    }
}


function Invoke-MsixSelfSign {
    <#
    .SYNOPSIS
        End-to-end: detect if an .msix needs a self-signed cert, generate one
        matching the manifest Publisher, sign the package, return the cert +
        signed-package paths ready for Start-MsixSandbox -CertPath.

    .DESCRIPTION
        Does NOT rewrite the manifest Publisher: it reads the existing
        Identity/Publisher and generates a certificate whose Subject matches
        it. To change the publisher (and sign to match), use Update-MsixSigner.

        The .cer should be passed to New-MsixSandboxConfig -CertPath so the
        sandbox bootstrap installs it into LocalMachine\Root +
        TrustedPeople before installing the package. Start-MsixSandbox
        -AutoSign calls this automatically.

        Renamed from Invoke-MsixSelfSignAndDebug in 0.71.3 (it only signs; it
        never attached a debugger). The old name remains as an alias.

    .PARAMETER PackagePath
        The .msix to sign in place.

    .PARAMETER Force
        Re-sign even if the package already has a valid signature.

    .EXAMPLE
        $r = Invoke-MsixSelfSign -PackagePath app.msix
        Start-MsixSandbox -DropFolder (Split-Path -Path $r.PackagePath) `
                          -PackageName (Split-Path -Path $r.PackagePath -Leaf) `
                          -CertPath $r.CertPath
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [switch]$Force
    )

    $check = Test-MsixSignature -PackagePath $PackagePath
    if (-not $check.NeedsSelfSign -and -not $Force) {
        Write-MsixLog -Level Info -Message "Package signature is valid ($($check.Status)); skipping self-sign. Use -Force to override."
        return [pscustomobject]@{
            PackagePath = $PackagePath
            CertPath    = $null
            PfxPath     = $null
            Signed      = $false
            Reason      = "Already $($check.Status)"
        }
    }

    if (-not $PSCmdlet.ShouldProcess($PackagePath, 'Self-sign with auto-generated cert')) { return }

    $cert = New-MsixSelfSignedCertificate -PackagePath $PackagePath
    Invoke-MsixSigning -PackagePath $PackagePath -Pfx $cert.PfxPath -PfxPassword $cert.PfxPassword

    return [pscustomobject]@{
        PackagePath = $PackagePath
        CertPath    = $cert.CertPath
        PfxPath     = $cert.PfxPath
        Thumbprint  = $cert.Thumbprint
        Subject     = $cert.Subject
        Signed      = $true
    }
}


# Backward-compatible alias: the old name implied debugging, but the function
# only ever signed (renamed in 0.71.3).
Set-Alias Invoke-MsixSelfSignAndDebug Invoke-MsixSelfSign
