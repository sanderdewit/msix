# =============================================================================
# App isolation (AppContainer / Win32 App Isolation)
# -----------------------------------------------------------------------------
# Makes a packaged Win32 app run in an AppContainer, where Windows denies it
# everything that the package does not ask for. Two modes:
#   AppContainer (default): a plain AppContainer. Windows denies without asking.
#   AppSilo:                Win32 App Isolation (preview, Windows 11 24H2 /
#                           build 26100 and later): an AppContainer in an app
#                           silo, with the isolatedWin32-* capabilities. With
#                           isolatedWin32-promptForAccess Windows asks the user
#                           when the app opens a file.
#
# What Windows makes of a manifest, read from the token of the running app
# (build 26100, Windows Sandbox, December 2026):
#   - EntryPoint="Windows.PartialTrustApplication" gives an AppContainer, and so
#     does uap10:TrustLevel="appContainer".
#   - The uap18 attributes give the silo, but Windows reads them only when
#     MaxVersionTested is 10.0.26226.0 or higher. Below that the other
#     attributes decide: full trust, or a plain AppContainer.
#   - runFullTrust does not switch the isolation off, but an isolated app in a
#     package that has it can use the internet, asked for or not.
#   - An app in a plain AppContainer does not start (0x80070057) when the package
#     has an isolatedWin32-* capability.
#   - A program without relocation information does not start in either mode
#     (0x8007026F).
#   - A package that has a certificate (windows.certificates) and an
#     isolatedWin32-* capability does not install (0x80073CF6).
# MakeAppx and Windows reject the full-trust entry point without runFullTrust.
# So both modes use the partial-trust one. Where Windows does not read the uap18
# attributes, the app is then still in an AppContainer, never at full trust.
#
# Reference:
#   https://learn.microsoft.com/windows/msix/msix-container
#   https://learn.microsoft.com/windows/win32/secauthz/app-isolation-overview
#   https://learn.microsoft.com/windows/win32/secauthz/app-isolation-supported-capabilities
#
# Important: this is OPT-IN. Most MSIX packages should NOT enable isolation —
# many legacy apps will break because they rely on broad filesystem/registry
# access. Validate with Test-MsixIsolation / Get-MsixIsolationAdvice.
# =============================================================================

# The isolatedWin32-* capabilities of Microsoft's list. They are also the only
# ones that Windows registers (builds 26100 and 26300): with any other name the
# package installs and the app starts, but the name gives it nothing.
# Source: https://learn.microsoft.com/windows/win32/secauthz/app-isolation-supported-capabilities
# Key = capability name; Value = short description for Get-MsixIsolationCapability output.
$script:KnownIsolationCapabilities = [ordered]@{
    'isolatedWin32-promptForAccess'            = 'Windows asks the user when the app opens a file or folder that it may not use'
    'isolatedWin32-accessToPublisherDirectory' = 'Read and write folders whose name ends with the publisher ID, such as C:\ProgramData\Contoso_8wekyb3d8bbwe'
    'isolatedWin32-shellExtensionContextMenu'  = 'Show COM-based entries in the Explorer context menu (on build 26100 the menu also works without it)'
    'isolatedWin32-sysTrayIcon'                = 'Show an icon and notifications in the system tray'
    'isolatedWin32-print'                      = 'Print through GDI, as most Win32 apps do (on build 26100 it only helps a 32-bit app)'
    # Minimal-access group (for apps that cannot use prompting). Each one opens
    # that one folder, not the files and folders in it.
    'isolatedWin32-volumeRootMinimal'          = 'List the root of the system drive (C:\)'
    'isolatedWin32-profilesRootMinimal'        = 'List C:\Users'
    'isolatedWin32-userProfileMinimal'         = 'Pass through the profile folder of the user, without listing it'
    'isolatedWin32-dotNetBreadcrumbStore'      = 'Write to the .NET breadcrumb store'
}

# Package capabilities that an isolated app needs for the network, in both
# modes: a plain <Capability>.
$script:KnownIsolationNetworkCapabilities = [ordered]@{
    'internetClient'             = 'Connect to the internet'
    'internetClientServer'       = 'Connect to the internet, and accept connections from it'
    'privateNetworkClientServer' = 'Connect to a home or work network, and accept connections from it'
}

# Device capabilities, for both modes: <DeviceCapability Name="…"/> in the
# default namespace — NOT rescap:Capability.
# Source: UWP capabilities section of the MS Learn page above.
$script:KnownIsolationDeviceCapabilities = [ordered]@{
    'microphone' = 'Access to the microphone audio feed'
    'webcam'     = 'Access to built-in camera or external webcam video feed'
}

# Windows reads the uap18 attributes from this MaxVersionTested on.
$script:AppSiloMaxVersionTested = [version]'10.0.26226.0'

# The namespace of the appSilo attribute before uap18, which the preview of the
# MSIX Packaging Tool wrote.
$script:AppSiloPreviewUri = 'http://schemas.microsoft.com/appx/manifest/preview/windows10/security/2'

# The fixups of the Package Support Framework that do not load in an
# AppContainer (a pattern for -match).
$script:IsolationPsfRedirection = 'FileRedirectionFixup|MFRFixup'

# Who may start a COM server of an app in a silo. The user, the system and
# administrators may do that already. A program in an AppContainer may not, and
# that includes the app itself (0x80070005). This lets it in, by the SID of the
# capability runFullTrust, which an app with a COM server always has. The label at
# the end is for its low integrity level.
$script:AppSiloComPermission = 'O:PSG:BUD:(A;;11;;;IU)(A;;11;;;SY)(A;;11;;;BA)' +
    '(A;;11;;;S-1-15-3-1024-1365790099-2797813016-1714917928-519942599-2377126242-1094757716-3949770552-3596009590)S:(ML;;NX;;;LW)'

# Extensions that MakeAppx and Windows reject for an Application in a plain
# AppContainer ("can't be declared with Partial Trust EntryPoint"). In an app
# silo it may have them.
$script:AppContainerRefusedExtensions = @(
    'windows.comServer'
    'windows.comInterface'
    'windows.fileExplorerContextMenus'
    'windows.fileExplorerClassicContextMenuHandler'
    'windows.toastNotificationActivation'
    'windows.fullTrustProcess'
    'windows.shortcut'
    'windows.autoPlayContent'
    'windows.autoPlayHandler'
    'windows.autoPlayDevice'
    'windows.appExtension'
    'windows.appExtensionHost'
    'windows.shareTarget'
)

function Get-MsixIsolationCapability {
    <#
    .SYNOPSIS
        Returns the capabilities that help an isolated app, for
        Add-MsixAppIsolation -Capabilities.

    .DESCRIPTION
        Returns one object per capability with the following properties:
          Name        — the string to pass to -Capabilities.
          ElementType — 'rescap:Capability' (isolatedWin32-*), 'Capability'
                        (network) or 'DeviceCapability' (microphone, webcam).
                        Add-MsixAppIsolation writes the right XML element.
          Mode        — the modes it is for. isolatedWin32-* is for AppSilo
                        only: an app in a plain AppContainer does not start with
                        it, so -Mode AppContainer leaves it out with a warning.
          Description — what it gives the app.

        Windows knows no other isolatedWin32-* names. The ones that earlier
        versions of this module listed as well, such as
        isolatedWin32-internetClient and isolatedWin32-fullFileSystemAccess,
        give an app nothing.

        The storage capabilities for UWP apps (documentsLibrary,
        broadFileSystemAccess and the like) are not in the list either: they do
        not open anything for the normal file calls of a Win32 app.

    .OUTPUTS
        [pscustomobject] with Name, ElementType, Mode, Description.

    .EXAMPLE
        # What can I give an app in a silo?
        Get-MsixIsolationCapability | Format-Table Name, Description

    .EXAMPLE
        # What can I use with -Mode AppContainer?
        Get-MsixIsolationCapability | Where-Object Mode -contains 'AppContainer'
    #>
    [OutputType([pscustomobject])]
    param()
    $tables = @(
        @{ ElementType = 'rescap:Capability'; Mode = @('AppSilo');                 Table = $script:KnownIsolationCapabilities }
        @{ ElementType = 'Capability';        Mode = @('AppContainer', 'AppSilo'); Table = $script:KnownIsolationNetworkCapabilities }
        @{ ElementType = 'DeviceCapability';  Mode = @('AppContainer', 'AppSilo'); Table = $script:KnownIsolationDeviceCapabilities }
    )
    foreach ($t in $tables) {
        foreach ($entry in $t.Table.GetEnumerator()) {
            [pscustomobject]@{
                Name        = $entry.Key
                ElementType = $t.ElementType
                Mode        = $t.Mode
                Description = $entry.Value
            }
        }
    }
}


function Add-MsixAppIsolation {
    <#
    .SYNOPSIS
        Makes a packaged Win32 app run isolated: in an AppContainer, or in a
        Win32 App Isolation silo.

    .DESCRIPTION
        Two modes (-Mode). In both the app runs in an AppContainer. Windows then
        denies it the files of the user, other folders on the drive, HKCU and the
        network. A capability of the package can open some of that, but not HKCU,
        and not a connection to the PC itself (localhost). The app's own package
        data (AppData) always works.

          AppContainer (default) — a plain AppContainer
            (https://learn.microsoft.com/windows/msix/msix-container):
            uap10:TrustLevel="appContainer", uap10:RuntimeBehavior="packagedClassicApp".
            Windows denies without asking. No capability opens the files of the
            user, not even a file that the user opens with the app.

          AppSilo — Win32 App Isolation (PREVIEW, Windows 11 24H2 / build
            26100+): the uap18 attributes, and the isolatedWin32-* capabilities.
            With isolatedWin32-promptForAccess, the default, Windows asks the
            user when the app opens a file, and remembers the answer. A file
            that the user picks in the file dialog of the app, or opens with the
            app in Explorer, needs no prompt.
            MaxVersionTested is raised to 10.0.26226.0, because below that
            Windows ignores the uap18 attributes, and MinVersion to
            10.0.26100.0: the package no longer installs before 24H2.

        Both use EntryPoint="Windows.PartialTrustApplication". The full-trust
        entry point is not an option: it needs runFullTrust, and wherever Windows
        does not read the uap18 attributes the app would run at full trust.

        runFullTrust is removed, unless something in the package still needs it:
        an Application that stays as it is, a service, a firewall rule or a COM
        server. The app is isolated with it as well, but Windows then lets it use
        the internet. The log says what needs it.

        An alias, startup task or other extension of the Application that starts
        a program at full trust is changed along with it. Otherwise the app would
        still run without isolation when it is started that way. Some stay at
        full trust, and a warning names them: a service, and in AppSilo mode a
        full trust process and an extension that starts another program than the
        Application does. Test-MsixIsolation shows them in its Notes.

        Repacks and re-signs the package.

        WARNING: opt-in. Many legacy apps break under isolation because they
        expect broad filesystem/registry access. Validate with the Application
        Capability Profiler (ACP) first:
        https://github.com/microsoft/win32-app-isolation/releases

        NOTE: a silo has limits (seen on build 26100). After a Yes for one file,
        Windows denies the app the other files in that folder, without asking. And
        once the user has answered a prompt, picked a file in the file dialog or
        opened one with the app, renaming and replacing files fails everywhere,
        also in its own data folder and after a new start; writing and deleting
        still work. Test an app that saves its files that way.

        NOTE: the Package Support Framework works in an isolated app too, except
        for its file redirection. For files in the app's own folder, use
        Set-MsixInstalledLocationVirtualization.

        NOTE: an app in a plain AppContainer cannot have a COM server (one on
        package level may stay), Explorer context menu, toast activation, full
        trust process, shortcut, AutoPlay, share target or app extension: MakeAppx
        rejects the package. This cmdlet says which one is in the way. -Mode
        AppSilo keeps them. MakeAppx then has to be the one of Windows SDK
        10.0.26100 or later (Install-MsixSdkTool): an older one still rejects them.
        By default Windows does not let the app itself start its COM server from
        the silo. This cmdlet sets LaunchAndActivationPermission on that server,
        unless it has one, so that it may.

        NOTE: isolate the app last. MakeAppx rejects a startup task, service,
        Explorer menu or shell handler that you add after it.

        NOTE: Windows does not install a package with a certificate in it
        (windows.certificates) and an isolatedWin32-* capability. With
        -Capabilities @() the app still gets its silo, but Windows does not ask
        the user for files.

        NOTE: an isolated app cannot print through GDI, as most Win32 apps do. The
        exception is a 32-bit app in a silo with isolatedWin32-print (seen on
        build 26100). Test an app that prints.

    .PARAMETER PackagePath
        The .msix file to modify.

    .PARAMETER Mode
        AppContainer (default) — a plain AppContainer.
        AppSilo — preview Win32 App Isolation silo with the broker.

    .PARAMETER Capabilities
        Capabilities to declare; see Get-MsixIsolationCapability. For the
        network that is internetClient, in both modes. The isolatedWin32-* ones
        are for -Mode AppSilo. Default: none in -Mode AppContainer (strictest),
        isolatedWin32-promptForAccess in -Mode AppSilo.

    .PARAMETER AppId
        Isolate only the Application with this Id. The others stay as they are.
        Default: every Win32 <Application> in the package.

    .PARAMETER RemoveComServer
        Remove the COM servers of the Application and what needs them: the
        Explorer context menu, the toast activation, and preview and thumbnail
        handlers. That functionality is LOST. Without -AppId the COM servers on
        package level go too. -Mode AppContainer throws without this switch when
        the app has a COM server of its own. -Mode AppSilo does not need it:
        there the COM server runs in the silo too.

    .PARAMETER OutputPath
        Write the modified package here instead of overwriting -PackagePath.

    .PARAMETER SkipSigning
        Do not sign the resulting package.

    .PARAMETER Pfx
        Signing certificate.

    .PARAMETER PfxPassword
        Signing certificate.

    .EXAMPLE
        # AppContainer (strict): everything that was not granted is denied.
        Add-MsixAppIsolation -PackagePath app.msix -SkipSigning

    .EXAMPLE
        # AppContainer with internet access.
        Add-MsixAppIsolation -PackagePath app.msix `
            -Capabilities internetClient -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # Win32 App Isolation silo (preview): Windows asks the user for files,
        # and the app may use the internet.
        Add-MsixAppIsolation -PackagePath app.msix -Mode AppSilo `
            -Capabilities isolatedWin32-promptForAccess, internetClient -SkipSigning
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', 'AppId',
        Justification = 'Captured by the -Mutate scriptblock passed to _MsixMutateManifest.')]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [ValidateSet('AppContainer', 'AppSilo')]
        [string]$Mode = 'AppContainer',
        [string[]]$Capabilities,
        [string]$AppId,
        [switch]$RemoveComServer,
        [string]$OutputPath,
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    # Per-mode default capability set.
    if (-not $PSBoundParameters.ContainsKey('Capabilities')) {
        $Capabilities = if ($Mode -eq 'AppSilo') { @('isolatedWin32-promptForAccess') } else { @() }
    }

    $isWhatIf = -not $PSCmdlet.ShouldProcess($PackagePath, "Add App Isolation ($Mode)")

    _MsixMutateManifest -PackagePath $PackagePath -OutputPath $OutputPath `
        -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword `
        -WhatIfPreview:$isWhatIf `
        -Activity "Add App Isolation ($Mode)" -Mutate {
        param([xml]$manifest, [string]$root)
        _MsixApplyAppIsolation -Manifest $manifest -PackageRoot $root -Mode $Mode -Capabilities $Capabilities -AppId $AppId -RemoveComServer:$RemoveComServer
    }
}


function _MsixTestWin32Application {
    # A Win32 app has one of these entry points, or none (uap10:TrustLevel says
    # it then). That of a UWP app is the name of its own class.
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.Xml.XmlElement]$Application)
    return $Application.GetAttribute('EntryPoint') -in '', 'Windows.FullTrustApplication', 'Windows.PartialTrustApplication'
}


function _MsixGetTargetVersion {
    # MinVersion or MaxVersionTested of the TargetDeviceFamily that counts on a
    # PC: Windows.Desktop, or else the first one. 0.0 when there is none.
    [OutputType([version])]
    param(
        [Parameter(Mandatory)] [xml]$Manifest,
        [Parameter(Mandatory)] [ValidateSet('MinVersion', 'MaxVersionTested')] [string]$Name
    )
    $families = @($Manifest.Package.Dependencies.TargetDeviceFamily | Where-Object { $_ })
    $family   = @($families | Where-Object { $_.GetAttribute('Name') -eq 'Windows.Desktop' }) + $families | Select-Object -First 1
    $version  = [version]'0.0'
    if ($family) { $null = [version]::TryParse($family.GetAttribute($Name), [ref]$version) }
    return $version
}


function _MsixGetApplicationIsolation {
    <#
    How an Application is isolated: 'AppSilo', 'AppContainer' or 'None'.
    Declared is what its attributes ask for, Actual is what its process gets.
    The two differ when Windows does not read the uap18 attributes. (Measured;
    see the top of this file.)
    #>
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)] [xml]$Manifest,
        [Parameter(Mandatory)] [System.Xml.XmlElement]$Application
    )
    $trust  = $Application.GetAttribute('TrustLevel', (Get-MsixManifestNamespaceUri -Prefix 'uap10'))
    $actual = 'None'
    if ($trust -eq 'appContainer' -or (-not $trust -and $Application.GetAttribute('EntryPoint') -notin '', 'Windows.FullTrustApplication')) { $actual = 'AppContainer' }
    $declared = $actual

    $silo = $Application.GetAttributeNode('RuntimeBehavior', (Get-MsixManifestNamespaceUri -Prefix 'uap18'))
    if ($silo -and $silo.Value -eq 'appSilo') {
        $declared = 'AppSilo'
        # A namespace that is not in IgnorableNamespaces is always read.
        $ignorable = ($Manifest.DocumentElement.GetAttribute('IgnorableNamespaces') -split '\s+') -contains $silo.Prefix
        if (-not $ignorable -or (_MsixGetTargetVersion -Manifest $Manifest -Name 'MaxVersionTested') -ge $script:AppSiloMaxVersionTested) { $actual = 'AppSilo' }
    } elseif ($Application.GetAttribute('RuntimeBehavior', $script:AppSiloPreviewUri) -eq 'appSilo' -and $actual -eq 'AppContainer') {
        $declared = 'AppSilo'
        $actual   = 'AppSilo'
    }
    return [pscustomobject]@{ Declared = $declared; Actual = $actual }
}


function _MsixSetApplicationIsolation {
    # Writes the attributes of one mode on an Application and takes those of the
    # other modes away. 'None' is a normal app at full trust.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Pure in-memory transform on a caller-owned XmlDocument.')]
    param(
        [Parameter(Mandatory)] [System.Xml.XmlElement]$Application,
        [Parameter(Mandatory)] [ValidateSet('None', 'AppContainer', 'AppSilo')] [string]$Mode
    )
    $uri = @{ uap10 = (Get-MsixManifestNamespaceUri -Prefix 'uap10'); uap18 = (Get-MsixManifestNamespaceUri -Prefix 'uap18') }
    foreach ($name in 'EntryPoint', 'TrustLevel', 'RuntimeBehavior') {
        foreach ($u in $uri.uap10, $uri.uap18, $script:AppSiloPreviewUri) { $Application.RemoveAttribute($name, $u) }
    }
    $Application.SetAttribute('EntryPoint', $(if ($Mode -eq 'None') { 'Windows.FullTrustApplication' } else { 'Windows.PartialTrustApplication' }))

    $prefix = 'uap10'
    $attributes = [ordered]@{}
    if ($Mode -eq 'AppContainer') { $attributes = [ordered]@{ TrustLevel = 'appContainer'; RuntimeBehavior = 'packagedClassicApp' } }
    if ($Mode -eq 'AppSilo') {
        $prefix = 'uap18'
        $attributes = [ordered]@{ EntryPoint = 'Isolated.App'; TrustLevel = 'appContainer'; RuntimeBehavior = 'appSilo' }
    }
    foreach ($name in $attributes.Keys) {
        $attribute = $Application.OwnerDocument.CreateAttribute($prefix, $name, $uri[$prefix])
        $attribute.Value = $attributes[$name]
        $null = $Application.Attributes.Append($attribute)
    }

    # A COM server that runs in a process of its own. One with a permission that
    # somebody else wrote stays as it is.
    foreach ($server in $Application.SelectNodes(".//*[local-name()='ExeServer' or local-name()='SurrogateServer']")) {
        $permission = $server.GetAttribute('LaunchAndActivationPermission')
        if ($Mode -eq 'AppSilo' -and -not $permission) {
            $server.SetAttribute('LaunchAndActivationPermission', $script:AppSiloComPermission)
            Write-MsixLog -Level Info -Message "The app may start its COM server '$($server.GetAttribute('DisplayName'))' from the silo too (LaunchAndActivationPermission)."
        } elseif ($Mode -ne 'AppSilo' -and $permission -eq $script:AppSiloComPermission) {
            $server.RemoveAttribute('LaunchAndActivationPermission')
        }
    }
}


function _MsixTestFullTrustEntryPoint {
    # Does this Application or Extension start its program at full trust?
    [OutputType([bool])]
    param([Parameter(Mandatory)] [System.Xml.XmlElement]$Element)
    return $Element.GetAttribute('EntryPoint') -eq 'Windows.FullTrustApplication' -or
           $Element.GetAttribute('TrustLevel', (Get-MsixManifestNamespaceUri -Prefix 'uap10')) -eq 'mediumIL' -or
           $Element.GetAttribute('Category') -eq 'windows.fullTrustProcess'
}


function _MsixGetFullTrustUse {
    # What in the manifest needs runFullTrust: without it MakeAppx rejects the
    # package (0x80080204).
    [OutputType([string])]
    param([Parameter(Mandatory)] [xml]$Manifest)
    $always = 'windows.comServer', 'windows.comInterface', 'windows.fullTrustProcess', 'windows.firewallRules'
    foreach ($node in $Manifest.SelectNodes("//*[local-name()='Application' or local-name()='Extension']")) {
        if ($node.LocalName -eq 'Extension' -and $node.GetAttribute('Category') -in $always) { $node.GetAttribute('Category') }
        elseif (-not (_MsixTestFullTrustEntryPoint -Element $node)) { continue }
        elseif ($node.LocalName -eq 'Application') { "Application '$($node.GetAttribute('Id'))'" }
        else { "$($node.GetAttribute('Category')) ($($node.GetAttribute('Executable')))" }
    }
}


function _MsixGetAppContainerObstacle {
    # What MakeAppx does not let an Application have in a plain AppContainer.
    [OutputType([string])]
    param([Parameter(Mandatory)] [System.Xml.XmlElement]$Application)
    foreach ($ext in $Application.SelectNodes("*[local-name()='Extensions']/*")) {
        $category = $ext.GetAttribute('Category')
        if ($category -in $script:AppContainerRefusedExtensions) { $category }
        elseif ($ext.SelectSingleNode(".//*[local-name()='Verb' and @Parameters]")) { "$category with a verb that has Parameters" }
    }
}


function _MsixGetMakeAppxVersion {
    # The version of the MakeAppx that packs.
    [OutputType([version])]
    param()
    $info = (Get-Item -LiteralPath (_MsixToolPath -Name 'MakeAppx.exe')).VersionInfo
    [version]::new($info.FileMajorPart, $info.FileMinorPart, $info.FileBuildPart, $info.FilePrivatePart)
}


function _MsixGetCertificateConflict {
    # The capabilities with which Windows does not install a package that has a
    # certificate in it (0x80073CF6).
    [OutputType([string])]
    param([Parameter(Mandatory)] [xml]$Manifest)
    if (-not $Manifest.SelectSingleNode("//*[local-name()='Extension' and @Category='windows.certificates']")) { return }
    foreach ($node in $Manifest.SelectNodes("/*/*[local-name()='Capabilities']/*")) {
        if ($script:KnownIsolationCapabilities.Contains($node.GetAttribute('Name'))) { $node.GetAttribute('Name') }
    }
}


function _MsixRemoveComServer {
    <#
    Takes the COM servers and the Explorer context menu out of the given
    Applications (-PackageLevel: and out of the package itself), and everything
    that refers to their classes: MakeAppx rejects a reference to a class that
    is gone. Of a file type association only the preview, thumbnail or property
    handler goes; the file type itself stays.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '',
        Justification = 'Pure in-memory transform on a caller-owned XmlDocument.')]
    param(
        [Parameter(Mandatory)] [xml]$Manifest,
        [Parameter(Mandatory)] [System.Xml.XmlElement[]]$Application,
        [switch]$PackageLevel
    )
    $categories = 'windows.comServer', 'windows.comInterface', 'windows.fileExplorerContextMenus', 'windows.fileExplorerClassicContextMenuHandler'
    $owners = @($Application)
    if ($PackageLevel) { $owners += $Manifest.DocumentElement }
    $nodes = @($owners | ForEach-Object { $_.SelectNodes("*[local-name()='Extensions']/*") } | Where-Object { $_.GetAttribute('Category') -in $categories })
    $classes = @($nodes | ForEach-Object { $_.SelectNodes(".//*[local-name()='Class']") } | ForEach-Object { $_.GetAttribute('Id') })
    $nodes += foreach ($node in $Manifest.SelectNodes("//*[local-name()='Extension']//*")) {
        if (-not @($node.Attributes | Where-Object { $_.Value.Trim('{}') -in $classes })) { continue }
        $extension = $node.SelectSingleNode("ancestor::*[local-name()='Extension']")
        if ($extension.GetAttribute('Category') -eq 'windows.fileTypeAssociation') { $node } else { $extension }
    }
    foreach ($node in $nodes) {
        if (-not (_MsixTestXmlNodeAttached -Node $node)) { continue }     # gone already
        _MsixRemoveXmlElement -Node $node
        $what = if ($node.LocalName -eq 'Extension') { $node.GetAttribute('Category') } else { $node.LocalName }
        Write-MsixLog -Level Warning -Message "Removed '$what' (-RemoveComServer): the COM server and what needs it are gone from this package."
    }
    foreach ($empty in @($Manifest.SelectNodes("//*[local-name()='Extensions' and not(*)]"))) { $null = $empty.ParentNode.RemoveChild($empty) }
}


function _MsixTestNoRelocation {
    <#
    True for a program that was linked without relocation information (/FIXED),
    like some older programs. It can only run at one address, and Windows does
    not start it in an AppContainer (0x8007026F). The program is a file, or a
    file in the .msix of -PackagePath.
    #>
    [OutputType([bool])]
    param(
        [Parameter(Mandatory)] [string]$Path,
        [string]$PackagePath
    )
    $zip = $null
    $stream = $null
    try {
        if ($PackagePath) {
            Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction SilentlyContinue
            $zip   = [System.IO.Compression.ZipFile]::OpenRead((Get-Item -LiteralPath $PackagePath -ErrorAction Stop).FullName)
            $entry = $zip.Entries | Where-Object { (_MsixNormalizePackagePath -Path ([Uri]::UnescapeDataString($_.FullName))) -eq $Path } | Select-Object -First 1
            $stream = $entry.Open()
        } else {
            $stream = [System.IO.File]::OpenRead($Path)
        }
        $head = [byte[]]::new(8192)
        for ($length = 0; $length -lt $head.Length; $length += $read) {
            $read = $stream.Read($head, $length, $head.Length - $length)
            if ($read -eq 0) { break }
        }
        $pe = [BitConverter]::ToInt32($head, 0x3C)
        # 'MZ', 'PE', and IMAGE_FILE_RELOCS_STRIPPED in the characteristics.
        return $head[0] -eq 0x4D -and $head[1] -eq 0x5A -and [BitConverter]::ToUInt32($head, $pe) -eq 0x4550 -and [bool]($head[$pe + 22] -band 1)
    } catch {
        return $false     # not there, or not a program: MakeAppx has its own checks
    } finally {
        if ($stream) { $stream.Dispose() }
        if ($zip) { $zip.Dispose() }
    }
}


function _MsixApplyAppIsolation {
    # Module-private core of Add-MsixAppIsolation, shared with the AppIsolation
    # stage of Invoke-MsixPipeline so that the two give the same package (issue
    # #97). -PackageRoot is the unpacked package.
    param(
        [Parameter(Mandatory)][xml]$Manifest,
        [ValidateSet('AppContainer', 'AppSilo')]
        [string]$Mode = 'AppContainer',
        [string[]]$Capabilities = @(),
        [string]$AppId,
        [switch]$RemoveComServer,
        [string]$PackageRoot
    )

    # ── Locate target Application(s) ──────────────────────────────────────
    $all  = @($Manifest.Package.Applications.Application | Where-Object { $null -ne $_ })
    $apps = $all
    if ($AppId) {
        $apps = @($apps | Where-Object { $_.GetAttribute('Id') -eq $AppId })
        if (-not $apps) { throw "Application '$AppId' not found in the manifest." }
    }
    if (-not $apps) { throw 'No <Application> element found in the manifest.' }
    $apps = @($apps | Where-Object { _MsixTestWin32Application -Application $_ })
    if (-not $apps) { throw 'There is no Win32 app to isolate: a UWP app always runs in an AppContainer.' }

    # With -AppId a COM server on package level stays: the other apps may use it.
    if ($RemoveComServer) { _MsixRemoveComServer -Manifest $Manifest -Application $apps -PackageLevel:(-not $AppId) }

    foreach ($app in $apps) {
        $id  = $app.GetAttribute('Id')
        $exe = $app.GetAttribute('Executable')

        # ── What cannot run isolated ──────────────────────────────────────
        if ($PackageRoot) {
            $program = _MsixGetApplicationProgram -Workspace $PackageRoot -Application $app
            if ($program -and (_MsixTestNoRelocation -Path (Join-Path -Path $PackageRoot -ChildPath $program))) {
                throw "Cannot isolate Application '$id': '$program' has no relocation information, and Windows does not start such a program in an AppContainer (0x8007026F). That goes for both modes."
            }
        }
        $obstacles = @(_MsixGetAppContainerObstacle -Application $app | Sort-Object -Unique)
        if ($obstacles -and $Mode -eq 'AppContainer') {
            $hint = if ($obstacles -contains 'windows.comServer') { ' With -RemoveComServer the COM server goes, together with its Explorer context menu and toast activation: that functionality is then lost.' }
            throw "Cannot isolate Application '$id' in an AppContainer: Windows does not let it have $($obstacles -join ', ').$hint With -Mode AppSilo the app keeps it."
        }
        if ($obstacles -and $PackageRoot) {
            # An older MakeAppx does not know the silo: it sees a plain AppContainer.
            $makeAppx = _MsixGetMakeAppxVersion
            if ($makeAppx -lt [version]'10.0.26100.0') {
                Write-MsixLog -Level Warning -Message "MakeAppx $makeAppx does not know Win32 App Isolation, and can refuse this package (0x80080204) because Application '$id' has $($obstacles -join ', '). Use the one of Windows SDK 10.0.26100 or later: Install-MsixSdkTool."
            }
        }

        # ── Extensions with an entry point of their own ───────────────────
        # One at full trust would start the app without isolation.
        foreach ($ext in $app.SelectNodes("*[local-name()='Extensions']/*")) {
            $isPartial = $ext.GetAttribute('EntryPoint') -eq 'Windows.PartialTrustApplication'
            if (-not $isPartial -and -not (_MsixTestFullTrustEntryPoint -Element $ext)) { continue }
            $category = $ext.GetAttribute('Category')
            $extExe   = $ext.GetAttribute('Executable')
            $isOther  = $extExe -and $extExe.Replace('/', '\') -ne $exe.Replace('/', '\')
            if ($category -eq 'windows.service' -or ($Mode -eq 'AppSilo' -and ($isOther -or $category -eq 'windows.fullTrustProcess'))) {
                # Windows has no silo for the program of an extension: it does not
                # register the package then (0x80070057).
                $how = if ($isPartial) { 'in a plain AppContainer. It does not start when the package has an isolatedWin32-* capability' } else { 'at full trust, so without isolation' }
                Write-MsixLog -Level Warning -Message "'$category' of Application '$id' still starts '$extExe' $how."
                continue
            }
            foreach ($name in 'TrustLevel', 'RuntimeBehavior') { $ext.RemoveAttribute($name, (Get-MsixManifestNamespaceUri -Prefix 'uap10')) }
            if ($Mode -eq 'AppContainer') {
                $ext.SetAttribute('EntryPoint', 'Windows.PartialTrustApplication')
            } else {
                # Without these two it starts the way the Application does.
                $ext.RemoveAttribute('EntryPoint')
                $ext.RemoveAttribute('Executable')
            }
            Write-MsixLog -Level Info -Message "'$category' of Application '$id' starts isolated too."
        }

        # PSF works in an AppContainer too, but for this fixup.
        if ($PackageRoot -and (_MsixTestPsfLauncherPath -Path $exe)) {
            $psf = _MsixFindPsfConfig -Workspace $PackageRoot -LauncherPath $exe -AppId $id
            if (@($psf.Config.processes.fixups.dll) -match $script:IsolationPsfRedirection) {
                Write-MsixLog -Level Warning -Message "Application '$id' uses the file redirection of the Package Support Framework. That fixup does not load in an AppContainer: Windows denies what it would have redirected. The other fixups keep working. For files in the app's own folder, Set-MsixInstalledLocationVirtualization works."
            }
        }

        # ── The Application itself ────────────────────────────────────────
        Add-MsixManifestNamespace -Manifest $Manifest -Prefix $(if ($Mode -eq 'AppSilo') { 'uap18' } else { 'uap10' })
        _MsixSetApplicationIsolation -Application $app -Mode $Mode
        Write-MsixLog -Level Info -Message "Isolation set on Application '$id' (Mode=$Mode, EntryPoint=Windows.PartialTrustApplication, TrustLevel=appContainer)."
    }

    # ── Windows versions ──────────────────────────────────────────────────
    if ($Mode -eq 'AppSilo') {
        Set-MsixManifestMaxVersionTested -Manifest $Manifest -MinBuild $script:AppSiloMaxVersionTested.Build

        $isoMin = [version]'10.0.26100.0'
        $desktopTdf = @($Manifest.Package.Dependencies.TargetDeviceFamily) |
            Where-Object { $_.GetAttribute('Name') -eq 'Windows.Desktop' }
        if (-not $desktopTdf) {
            Write-MsixLog -Level Warning -Message 'No Windows.Desktop TargetDeviceFamily found; cannot raise MinVersion. Win32 App Isolation needs Windows.Desktop 10.0.26100.0 (Windows 11 24H2).'
        }
        foreach ($tdf in $desktopTdf) {
            $old = $tdf.GetAttribute('MinVersion')
            $cur = $null
            $parsed = [version]::TryParse($old, [ref]$cur)
            if (-not $parsed -or $cur -lt $isoMin) {
                $tdf.SetAttribute('MinVersion', '10.0.26100.0')
                Write-MsixLog -Level Warning -Message "TargetDeviceFamily 'Windows.Desktop' MinVersion raised from '$old' to 10.0.26100.0 (required for the appSilo preview). The package will no longer install on Windows older than 24H2."
            }
        }
    }

    # ── runFullTrust ──────────────────────────────────────────────────────
    $capsNode = _MsixGetOrCreateCapabilities -Manifest $Manifest
    $needed = @(_MsixGetFullTrustUse -Manifest $Manifest | Sort-Object -Unique)
    if ($needed) {
        $null = _MsixAddManifestCapability -Manifest $Manifest -Name 'runFullTrust'
        Write-MsixLog -Level Warning -Message "The package keeps runFullTrust, because this needs it: $($needed -join ', '). With that capability Windows also lets the isolated app use the internet."
    } else {
        foreach ($n in @($capsNode.ChildNodes)) {
            if ($n.LocalName -eq 'Capability' -and $n.GetAttribute('Name') -eq 'runFullTrust') {
                $null = $capsNode.RemoveChild($n)
                Write-MsixLog -Level Info -Message 'Removed runFullTrust: nothing in the package needs it any more.'
            }
        }
    }

    # ── The other capabilities ────────────────────────────────────────────
    foreach ($cap in @($Capabilities | Where-Object { $_ })) {
        if ($cap -like 'isolatedWin32-*') {
            if ($Mode -eq 'AppContainer') {
                Write-MsixLog -Level Warning -Message "'$cap' is an appSilo (Win32 App Isolation) capability and is ignored in -Mode AppContainer: the app would not start with it. Use -Mode AppSilo for isolatedWin32-* capabilities."
                continue
            }
            if (-not $script:KnownIsolationCapabilities.Contains($cap)) {
                $plain = $cap.Substring('isolatedWin32-'.Length)
                $hint  = if ($script:KnownIsolationNetworkCapabilities.Contains($plain)) { "Use '$plain' instead." } else { 'See Get-MsixIsolationCapability.' }
                Write-MsixLog -Level Warning -Message "Windows does not know the capability '$cap': it gives the app nothing. $hint"
            }
            $ns = 'rescap'
        } else {
            # Device capabilities have their own element; another package
            # capability goes in the namespace the table gives.
            $ns = if ($script:KnownIsolationDeviceCapabilities.Contains($cap)) { 'device' } else { $script:KnownCapabilities[$cap] }
            if (-not $ns) {
                Write-MsixLog -Level Warning -Message "Capability '$cap' is not in the known-capabilities table; emitting a plain <Capability>. Verify it is valid for an AppContainer app."
                $ns = 'standard'
            }
        }
        $null = _MsixAddManifestCapability -Manifest $Manifest -Name $cap -Namespace $ns
    }
    if ($Mode -eq 'AppSilo' -and @($apps | Where-Object { $_.SelectSingleNode("*[local-name()='Extensions']/*[starts-with(@Category, 'windows.fileExplorer')]") }) -and
        -not $capsNode.SelectSingleNode("*[@Name='isolatedWin32-shellExtensionContextMenu']")) {
        Write-MsixLog -Level Info -Message 'The app has an Explorer context menu. Microsoft has the capability isolatedWin32-shellExtensionContextMenu for that. On Windows build 26100 the menu also works without it.'
    }

    # An app in a plain AppContainer does not start when the package has an
    # isolatedWin32-* capability, for instance one from an earlier -Mode AppSilo.
    $isolated = @($capsNode.ChildNodes | Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -like 'isolatedWin32-*' })
    $actual   = @($all | ForEach-Object { (_MsixGetApplicationIsolation -Manifest $Manifest -Application $_).Actual })
    if ($isolated -and $actual -contains 'AppContainer') {
        if ($actual -contains 'AppSilo') {
            throw 'This would give a package with one app in a silo and another in a plain AppContainer. A capability counts for the whole package, and the second app does not start with an isolatedWin32-* one. Isolate both in the same mode, or use -Capabilities without isolatedWin32-*.'
        }
        foreach ($n in $isolated) {
            $null = $capsNode.RemoveChild($n)
            Write-MsixLog -Level Info -Message "Removed '$($n.GetAttribute('Name'))': an app in a plain AppContainer does not start with it."
        }
    }

    $conflict = @(_MsixGetCertificateConflict -Manifest $Manifest)
    if ($conflict) {
        throw "The package has a certificate in it (windows.certificates), and Windows does not install such a package with $($conflict -join ', ') (0x80073CF6). Take the certificate out, or use -Capabilities without isolatedWin32-*, for instance -Capabilities @(). Windows then does not ask the user for files, but a file that the user picks in the file dialog or opens with the app still works."
    }
}


function Remove-MsixAppIsolation {
    <#
    .SYNOPSIS
        Reverses Add-MsixAppIsolation: returns the isolated apps in a package to
        normal full-trust packaged apps (Windows.FullTrustApplication +
        runFullTrust).

    .DESCRIPTION
        For every Win32 Application that is isolated: removes the uap10/uap18
        isolation attributes (TrustLevel / RuntimeBehavior / uap18:EntryPoint) and
        sets EntryPoint back to "Windows.FullTrustApplication", also on its
        extensions that start isolated. Applications that are not isolated stay
        as they are. The isolatedWin32-* capabilities go, and runFullTrust comes
        back.

        What Add-MsixAppIsolation cannot tell this cmdlet, stays:
          - MinVersion, which -Mode AppSilo raised to 10.0.26100.0. Set it back
            with -MinVersion, or the package still installs on Windows 11 24H2
            and later only.
          - Other capabilities, such as internetClient or microphone. They may
            have been there before.
          - A COM server that -RemoveComServer took out.

    .PARAMETER PackagePath
        The .msix file to modify.

    .PARAMETER MinVersion
        The MinVersion for Windows.Desktop, for instance 10.0.17763.0: the one
        that the package had before -Mode AppSilo raised it.

    .PARAMETER OutputPath
        Write the modified package here instead of overwriting -PackagePath.

    .PARAMETER SkipSigning
        Do not sign the resulting package.

    .PARAMETER Pfx
        Signing certificate.

    .PARAMETER PfxPassword
        Signing certificate.

    .EXAMPLE
        # Roll isolation back to a normal full-trust packaged app
        Remove-MsixAppIsolation -PackagePath app.msix -Pfx cert.pfx -PfxPassword $pw

    .EXAMPLE
        # After -Mode AppSilo: make it install on Windows 10 1809 again
        Remove-MsixAppIsolation -PackagePath app.msix -MinVersion 10.0.17763.0 -SkipSigning
    #>
    [CmdletBinding(SupportsShouldProcess)]
    param(
        [Parameter(Mandatory)]
        [string]$PackagePath,
        [ValidatePattern('^\d+(\.\d+){3}$')]
        [string]$MinVersion,
        [string]$OutputPath,
        [Alias('NoSign')]
        [switch]$SkipSigning,
        [string]$Pfx,
        [SecureString]$PfxPassword
    )

    PROCESS {
        # Pre-check: is there anything to undo?
        $preCheck = Get-MsixManifest -Path $PackagePath
        # Null-strip (#153): no <Applications> makes this @($null).
        $isolated = @($preCheck.Package.Applications.Application | Where-Object { $null -ne $_ } | Where-Object {
            (_MsixTestWin32Application -Application $_) -and (_MsixGetApplicationIsolation -Manifest $preCheck -Application $_).Declared -ne 'None' })
        $hasCaps = @($preCheck.Package.Capabilities.ChildNodes | Where-Object { $_.LocalName -eq 'Capability' -and $_.GetAttribute('Name') -like 'isolatedWin32-*' })
        if (-not $isolated -and -not $hasCaps -and -not $MinVersion) {
            Write-MsixLog -Level Info -Message 'No isolation capabilities or attributes found; nothing to do.'
            return
        }
        $isolatedIds = @($isolated | ForEach-Object { $_.GetAttribute('Id') })

        $isWhatIf = -not $PSCmdlet.ShouldProcess($PackagePath, 'Remove App Isolation')

        _MsixMutateManifest -PackagePath $PackagePath -OutputPath $OutputPath `
            -SkipSigning:$SkipSigning -Pfx $Pfx -PfxPassword $PfxPassword `
            -WhatIfPreview:$isWhatIf `
            -Activity 'Remove App Isolation' -Mutate {
            param([xml]$manifest)

            foreach ($app in @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ })) {
                $id = $app.GetAttribute('Id')
                if ($id -notin $isolatedIds) { continue }
                _MsixSetApplicationIsolation -Application $app -Mode None
                Write-MsixLog -Level Info -Message "Application '$id' is a normal app at full trust again."
                foreach ($ext in $app.SelectNodes("*[local-name()='Extensions']/*[@EntryPoint='Windows.PartialTrustApplication']")) {
                    $ext.SetAttribute('EntryPoint', 'Windows.FullTrustApplication')
                }
            }

            # Strip isolatedWin32-* capabilities.
            $capsNode = _MsixGetOrCreateCapabilities -Manifest $manifest
            foreach ($n in @($capsNode.ChildNodes)) {
                if ($n.LocalName -eq 'Capability' -and $n.GetAttribute('Name') -like 'isolatedWin32-*') {
                    $null = $capsNode.RemoveChild($n)
                    Write-MsixLog -Level Info -Message "Removed: $($n.GetAttribute('Name'))"
                }
            }

            # Required by the restored full-trust entry point.
            if (@(_MsixGetFullTrustUse -Manifest $manifest)) { $null = _MsixAddManifestCapability -Manifest $manifest -Name 'runFullTrust' }

            if ($MinVersion) {
                foreach ($tdf in @($manifest.Package.Dependencies.TargetDeviceFamily) | Where-Object { $_.GetAttribute('Name') -eq 'Windows.Desktop' }) {
                    Write-MsixLog -Level Info -Message "MinVersion of Windows.Desktop: $($tdf.GetAttribute('MinVersion')) -> $MinVersion."
                    $tdf.SetAttribute('MinVersion', $MinVersion)
                }
            } elseif ((_MsixGetTargetVersion -Manifest $manifest -Name 'MinVersion') -ge [version]'10.0.26100.0') {
                Write-MsixLog -Level Warning -Message 'MinVersion is still 10.0.26100.0 or higher, so the package installs on Windows 11 24H2 and later only. Use -MinVersion to set it back if -Mode AppSilo raised it.'
            }
        }
    }
}


function Test-MsixIsolation {
    <#
    .SYNOPSIS
        Tells whether a package WILL run isolated (static check), or whether a
        running process IS isolated (AppContainer token check).

    .DESCRIPTION
        Two ways:

        Package (static): reads the manifest the way Windows does and reports, per
        Application, the isolation its process gets (Mode: None / AppContainer /
        AppSilo) and a bottom-line WouldIsolate, with the reasons when that is
        False:
          - the app runs at full trust;
          - Windows does not start it. That is so for a program without
            relocation information, and for an app in a plain AppContainer when
            the package has an isolatedWin32-* capability;
          - Windows does not install the package. That is so for one with both a
            certificate (windows.certificates) and an isolatedWin32-* capability.
        Mode is what the process gets, not what the manifest asks for: Windows
        ignores the uap18 (AppSilo) attributes when MaxVersionTested is below
        10.0.26226.0.

        Blockers names what stands in the way of isolating the app, also for an
        app that is not isolated yet. Notes says what you should know about the
        isolation, such as a runFullTrust capability that opens the network.

        Process (runtime): reads the process token and reports IsAppContainer
        (the definitive S-1-15-2-* AppContainer SID check), IsAppSilo, the SID,
        the integrity level and the executable path — so a same-named desktop
        install can't be mistaken for the packaged app. Prompts alone are NOT
        proof of isolation (ASR rules also prompt); the token is.

    .PARAMETER PackagePath
        Static mode: the .msix file to analyse (read-only).

    .PARAMETER ProcessId
        Runtime mode: a process id to inspect.

    .PARAMETER PackageFamilyName
        Runtime mode: inspect every running process whose executable lives in
        this installed package's InstallLocation.

    .EXAMPLE
        # Before install: will this package isolate?
        Test-MsixIsolation -PackagePath .\app-isolated.msix

    .EXAMPLE
        # After launch: is the packaged app REALLY in an AppContainer?
        Test-MsixIsolation -PackageFamilyName 'NotepadPP_abcdef123'

    .EXAMPLE
        # Spot-check a single process
        Test-MsixIsolation -ProcessId 4242

    .OUTPUTS
        Static: [pscustomobject] per Application with Mode, EntryPoint,
        TrustLevel, RuntimeBehavior, HasRunFullTrust, Blockers, WouldIsolate,
        Reasons, Notes.
        Runtime: [pscustomobject] per process with IsAppContainer, IsAppSilo,
        Mode, AppContainerSid, IntegrityLevel, ExecutablePath, Isolated.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Package')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory, ParameterSetName = 'Package')]
        [string]$PackagePath,
        [Parameter(Mandatory, ParameterSetName = 'Process')]
        [int]$ProcessId,
        [Parameter(Mandatory, ParameterSetName = 'Family')]
        [string]$PackageFamilyName
    )

    if ($PSCmdlet.ParameterSetName -eq 'Package') {
        [xml]$manifest = Get-MsixManifest -Path $PackagePath

        $uap10Uri = Get-MsixManifestNamespaceUri -Prefix 'uap10'
        $uap18Uri = Get-MsixManifestNamespaceUri -Prefix 'uap18'
        $maxVersion = _MsixGetTargetVersion -Manifest $manifest -Name 'MaxVersionTested'

        $caps   = @($manifest.Package.Capabilities.ChildNodes | Where-Object { $_.LocalName -eq 'Capability' } | ForEach-Object { $_.GetAttribute('Name') })
        $hasRft = $caps -contains 'runFullTrust'
        $conflict = @(_MsixGetCertificateConflict -Manifest $manifest)

        foreach ($app in @($manifest.Package.Applications.Application | Where-Object { $null -ne $_ })) {
            $entry   = $app.GetAttribute('EntryPoint')
            $exe     = $app.GetAttribute('Executable')

            $trustLevel = $app.GetAttribute('TrustLevel', $uap18Uri)
            if (-not $trustLevel) { $trustLevel = $app.GetAttribute('TrustLevel', $uap10Uri) }
            $runtimeBehavior = $app.GetAttribute('RuntimeBehavior', $uap18Uri)
            if (-not $runtimeBehavior) { $runtimeBehavior = $app.GetAttribute('RuntimeBehavior', $uap10Uri) }

            $isolation = _MsixGetApplicationIsolation -Manifest $manifest -Application $app
            $mode      = $isolation.Actual
            $unread    = if ($mode -ne $isolation.Declared) { "Windows ignores the uap18 attributes, because MaxVersionTested is $maxVersion and not $script:AppSiloMaxVersionTested or higher" }

            $blockers = [System.Collections.Generic.List[string]]::new()
            if ($mode -ne 'AppSilo' -and (_MsixTestWin32Application -Application $app)) {
                foreach ($what in @(_MsixGetAppContainerObstacle -Application $app | Sort-Object -Unique)) { $blockers.Add("$what (not possible in a plain AppContainer; -Mode AppSilo keeps it)") }
            }
            if ($mode -eq 'AppContainer') {
                foreach ($cap in @($caps | Where-Object { $script:KnownIsolationCapabilities.Contains($_) })) { $blockers.Add("$cap capability (an app in a plain AppContainer does not start with it)") }
            }
            if ($exe -and (_MsixTestNoRelocation -Path (_MsixNormalizePackagePath -Path $exe) -PackagePath $PackagePath)) {
                $blockers.Add("'$exe' has no relocation information (Windows does not start it in an AppContainer)")
            }
            if ($conflict) { $blockers.Add("the certificate in the package together with $($conflict -join ', ') (Windows does not install such a package)") }

            $reasons = [System.Collections.Generic.List[string]]::new()
            if ($mode -eq 'None') {
                if ($unread) { $reasons.Add($unread) }
                $reasons.Add("the app runs at full trust (EntryPoint is '$entry')")
            }
            $reasons.AddRange($blockers)

            $notes = [System.Collections.Generic.List[string]]::new()
            if ($mode -ne 'None') {
                if ($unread) { $notes.Add("The app runs in a plain AppContainer, not in a silo: $unread.") }
                if ($hasRft) { $notes.Add('The app can use the internet, because the package has runFullTrust.') }
                foreach ($ext in $app.SelectNodes("*[local-name()='Extensions']/*")) {
                    if (_MsixTestFullTrustEntryPoint -Element $ext) { $notes.Add("'$($ext.GetAttribute('Category'))' starts '$($ext.GetAttribute('Executable'))' at full trust, so without isolation.") }
                }
            }
            if ($mode -eq 'AppSilo' -and (_MsixGetTargetVersion -Manifest $manifest -Name 'MinVersion') -lt [version]'10.0.26100.0') {
                $notes.Add('MinVersion allows Windows versions before 24H2 (10.0.26100.0), which do not have Win32 App Isolation.')
            }

            [pscustomobject]@{
                PSTypeName       = 'MSIX.IsolationStatus'
                ApplicationId    = $app.GetAttribute('Id')
                Executable       = $exe
                Mode             = $mode
                EntryPoint       = $entry
                TrustLevel       = $trustLevel
                RuntimeBehavior  = $runtimeBehavior
                HasRunFullTrust  = $hasRft
                Blockers         = @($blockers)
                WouldIsolate     = ($reasons.Count -eq 0)
                Reasons          = @($reasons)
                Notes            = @($notes)
            }
        }
        return
    }

    # ── Runtime: process-token inspection ────────────────────────────────
    _MsixEnsureTokenInspector

    $procs = @()
    if ($PSCmdlet.ParameterSetName -eq 'Process') {
        $procs = @(Get-Process -Id $ProcessId -ErrorAction Stop)
    } else {
        $pkg = Get-AppxPackage | Where-Object { $_.PackageFamilyName -eq $PackageFamilyName } | Select-Object -First 1
        if (-not $pkg) { throw "Installed package with family name '$PackageFamilyName' not found for the current user." }
        $loc = $pkg.InstallLocation
        $procs = @(Get-Process | Where-Object { $_.Path -and $_.Path.StartsWith($loc, [System.StringComparison]::OrdinalIgnoreCase) })
        if (-not $procs) {
            Write-MsixLog -Level Warning -Message "No running processes found under '$loc'. Launch the packaged app first (and note: a same-named desktop install does not count)."
            return
        }
    }

    foreach ($p in $procs) {
        $info = [MsixProcessTokenInspector]::Inspect($p.Id)
        $integrity = switch ($info.IntegrityRid) {
            { $_ -lt 0x1000 }  { 'Untrusted'; break }
            { $_ -lt 0x2000 }  { 'Low'; break }
            { $_ -lt 0x3000 }  { 'Medium'; break }
            { $_ -lt 0x4000 }  { 'High'; break }
            default            { 'System' }
        }
        [pscustomobject]@{
            PSTypeName      = 'MSIX.IsolationRuntimeStatus'
            ProcessId       = $p.Id
            ProcessName     = $p.ProcessName
            ExecutablePath  = $p.Path
            IsPackagedPath  = ($p.Path -like '*\WindowsApps\*')
            IsAppContainer  = $info.IsAppContainer
            IsAppSilo       = $info.IsAppSilo
            Mode            = $(if ($info.IsAppSilo) { 'AppSilo' } elseif ($info.IsAppContainer) { 'AppContainer' } else { 'None' })
            AppContainerSid = $info.AppContainerSid
            IntegrityLevel  = $integrity
            Isolated        = $info.IsAppContainer
        }
    }
}

function _MsixEnsureTokenInspector {
    # Compiles the P/Invoke token inspector once per session. Reading ANOTHER
    # process's token requires QueryLimitedInformation access; the definitive
    # isolation signal is TokenIsAppContainer + the S-1-15-2-* AppContainer SID,
    # and TokenIsAppSilo for the silo. A loaded type cannot be replaced: give it
    # another name when its fields change.
    if ('MsixProcessTokenInspector' -as [type]) { return }
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

public class MsixProcessTokenInfo
{
    public bool IsAppContainer;
    public bool IsAppSilo;
    public string AppContainerSid;
    public uint IntegrityRid;
}

public static class MsixProcessTokenInspector
{
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool OpenProcessToken(IntPtr process, uint access, out IntPtr token);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetTokenInformation(IntPtr token, int infoClass, IntPtr info, int len, out int retLen);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
    static extern bool ConvertSidToStringSid(IntPtr sid, out string sidString);
    [DllImport("advapi32.dll")]
    static extern IntPtr GetSidSubAuthority(IntPtr sid, uint index);
    [DllImport("advapi32.dll")]
    static extern IntPtr GetSidSubAuthorityCount(IntPtr sid);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr handle);

    const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
    const uint TOKEN_QUERY = 0x0008;
    const int TokenIntegrityLevel = 25;
    const int TokenIsAppContainer = 29;
    const int TokenAppContainerSid = 31;
    const int TokenIsAppSilo = 48;     // unknown to Windows before 24H2: the call fails, and the answer is no

    public static MsixProcessTokenInfo Inspect(int pid)
    {
        MsixProcessTokenInfo result = new MsixProcessTokenInfo();
        IntPtr process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (process == IntPtr.Zero)
            throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "OpenProcess failed for PID " + pid);
        IntPtr token = IntPtr.Zero;
        try
        {
            if (!OpenProcessToken(process, TOKEN_QUERY, out token))
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error(), "OpenProcessToken failed for PID " + pid);

            int retLen;
            IntPtr buf = Marshal.AllocHGlobal(4);
            try
            {
                if (GetTokenInformation(token, TokenIsAppContainer, buf, 4, out retLen))
                    result.IsAppContainer = Marshal.ReadInt32(buf) != 0;
                if (GetTokenInformation(token, TokenIsAppSilo, buf, 4, out retLen))
                    result.IsAppSilo = Marshal.ReadInt32(buf) != 0;
            }
            finally { Marshal.FreeHGlobal(buf); }

            if (result.IsAppContainer)
            {
                GetTokenInformation(token, TokenAppContainerSid, IntPtr.Zero, 0, out retLen);
                if (retLen > 0)
                {
                    IntPtr acBuf = Marshal.AllocHGlobal(retLen);
                    try
                    {
                        if (GetTokenInformation(token, TokenAppContainerSid, acBuf, retLen, out retLen))
                        {
                            IntPtr sid = Marshal.ReadIntPtr(acBuf);   // TOKEN_APPCONTAINER_INFORMATION.TokenAppContainer
                            string sidString;
                            if (sid != IntPtr.Zero && ConvertSidToStringSid(sid, out sidString))
                                result.AppContainerSid = sidString;
                        }
                    }
                    finally { Marshal.FreeHGlobal(acBuf); }
                }
            }

            GetTokenInformation(token, TokenIntegrityLevel, IntPtr.Zero, 0, out retLen);
            if (retLen > 0)
            {
                IntPtr ilBuf = Marshal.AllocHGlobal(retLen);
                try
                {
                    if (GetTokenInformation(token, TokenIntegrityLevel, ilBuf, retLen, out retLen))
                    {
                        IntPtr sid = Marshal.ReadIntPtr(ilBuf);       // TOKEN_MANDATORY_LABEL.Label.Sid
                        if (sid != IntPtr.Zero)
                        {
                            byte count = Marshal.ReadByte(GetSidSubAuthorityCount(sid));
                            result.IntegrityRid = (uint)Marshal.ReadInt32(GetSidSubAuthority(sid, (uint)(count - 1)));
                        }
                    }
                }
                finally { Marshal.FreeHGlobal(ilBuf); }
            }
        }
        finally
        {
            if (token != IntPtr.Zero) CloseHandle(token);
            CloseHandle(process);
        }
        return result;
    }
}
'@
}


function Get-MsixIsolationAdvice {
    <#
    .SYNOPSIS
        Turns access-denied rows from a ProcMon trace of an isolated app into
        concrete capability / consent suggestions for Add-MsixAppIsolation.

    .DESCRIPTION
        Run the app under isolation, capture with Invoke-MsixProcMonCapture,
        pull the failures with Get-MsixProcMonFailure, and feed them here.
        Each ACCESS DENIED row is mapped to a suggestion:

          - TCP/UDP operations     -> internetClient, in both modes.
          - files and folders      -> AppSilo: isolatedWin32-promptForAccess, or
                                      isolatedWin32-accessToPublisherDirectory
                                      for a folder in ProgramData whose name ends
                                      with a publisher ID.
                                      AppContainer: no capability opens them.
          - C:\ and C:\Users       -> AppSilo: isolatedWin32-volumeRootMinimal and
            themselves                isolatedWin32-profilesRootMinimal.
          - HKCU, HKLM writes      -> no capability opens them; the app needs a
                                      code change or cannot be isolated.

        Suggestions are aggregated (one per capability) with example paths and
        hit counts, ordered by hits.

    .PARAMETER Failures
        Failure rows (from Get-MsixProcMonFailure) or any objects with
        Path / Operation / Result properties. Accepts pipeline input.

    .PARAMETER CsvPath
        Alternative input: a ProcMon CSV export to read directly.

    .PARAMETER Mode
        Which isolation mode you are targeting; picks the capability
        vocabulary for the suggestions. Default: AppSilo.

    .EXAMPLE
        $pml  = Invoke-MsixProcMonCapture -PackageFamilyName 'MyApp_abc123def' -AppId 'App' -DurationSeconds 60
        Get-MsixProcMonFailure -PmlPath $pml | Get-MsixIsolationAdvice -Mode AppSilo

    .EXAMPLE
        Get-MsixIsolationAdvice -CsvPath .\trace.csv -Mode AppContainer

    .OUTPUTS
        [pscustomobject] per suggestion: SuggestedCapability, Mode, Hits,
        ExamplePaths, Rationale.
    #>
    [CmdletBinding(DefaultParameterSetName = 'Objects')]
    [OutputType([pscustomobject])]
    param(
        [Parameter(ParameterSetName = 'Objects', ValueFromPipeline)]
        [object[]]$Failures,
        [Parameter(Mandatory, ParameterSetName = 'Csv')]
        [string]$CsvPath,
        [ValidateSet('AppContainer', 'AppSilo')]
        [string]$Mode = 'AppSilo'
    )

    BEGIN {
        $all = [System.Collections.Generic.List[object]]::new()
    }
    PROCESS {
        foreach ($f in @($Failures)) { if ($null -ne $f) { $null = $all.Add($f) } }
    }
    END {
        if ($PSCmdlet.ParameterSetName -eq 'Csv') {
            if (-not (Test-Path -LiteralPath $CsvPath)) { throw "CSV not found: $CsvPath" }
            foreach ($row in (Import-Csv -Path $CsvPath)) { $null = $all.Add($row) }
        }

        $denied = @($all | Where-Object { $_.Result -match 'ACCESS DENIED|ACCESS_DENIED' })
        if (-not $denied) {
            Write-MsixLog -Level Info -Message 'No ACCESS DENIED rows found — nothing blocked; no additional capabilities suggested.'
            return
        }

        # Capability and rationale per kind of row; the measured behaviour is at
        # the top of this file.
        $silo = $Mode -eq 'AppSilo'
        $noFiles = '(none — files)', 'No capability lets an app in a plain AppContainer use files outside its own package data, not even a file that the user opens with it. With -Mode AppSilo Windows can ask the user.'
        $kinds = @{
            Network         = 'internetClient', 'Network operations were denied. A server on a home or work network can need privateNetworkClientServer.'
            MachineRegistry = '(none — HKLM writes)', 'The app writes to HKLM. No isolation capability grants that; the app needs a code change (per-user settings) or cannot be isolated.'
            UserRegistry    = '(none — HKCU)', 'The app uses HKCU. No isolation capability grants that; the app needs a code change (settings in its own package data) or cannot be isolated.'
            Files           = $noFiles
            Publisher       = $noFiles
            Root            = $noFiles
            Profiles        = $noFiles
            Other           = '(review individually)', 'Denied paths outside the known patterns — check whether the app can do without, or take a code change.'
        }
        if ($silo) {
            $kinds.Files     = 'isolatedWin32-promptForAccess', 'File access was denied. With this capability Windows asks the user, and remembers the answer. After a Yes for one file it denies the other files in that folder without asking (seen on build 26100). A file that the user picks in the file dialog of the app, or opens with the app in Explorer, needs no prompt, and neither does a folder in C:\ProgramData whose name ends with the publisher ID (isolatedWin32-accessToPublisherDirectory).'
            $kinds.Publisher = 'isolatedWin32-accessToPublisherDirectory', 'The folder name ends with a publisher ID. When that is the one of this package, the app can read and write there without a prompt.'
            $kinds.Root      = 'isolatedWin32-volumeRootMinimal', 'The app lists the root of the drive.'
            $kinds.Profiles  = 'isolatedWin32-profilesRootMinimal', 'The app lists C:\Users.'
        }

        $advice = foreach ($row in $denied) {
            $path = [string]$row.Path
            $kind = switch -Regex ($path) {
                { [string]$row.Operation -match '^(TCP|UDP)' }            { 'Network'; break }
                '^HKLM'                                                   { if ([string]$row.Operation -match 'RegSetValue|RegCreateKey') { 'MachineRegistry' } else { 'Other' }; break }
                '^(HKCU|HKU)'                                             { 'UserRegistry'; break }
                '^[A-Z]:\\?$'                                             { 'Root'; break }
                '^[A-Z]:\\Users\\?$'                                      { 'Profiles'; break }
                '^[A-Z]:\\ProgramData\\[^\\]*_[0-9a-hjkmnp-tv-z]{13}(\\|$)' { 'Publisher'; break }
                '^[A-Z]:\\(Windows|Program Files|Program Files \(x86\))(\\|$)' { 'Other'; break }
                '^([A-Z]:|\\\\)'                                          { 'Files'; break }
                default                                                   { 'Other' }
            }
            [pscustomobject]@{ Capability = $kinds[$kind][0]; Rationale = $kinds[$kind][1]; Path = $path }
        }
        $advice | Group-Object -Property Capability | Sort-Object -Property Count -Descending | ForEach-Object {
            [pscustomobject]@{
                PSTypeName          = 'MSIX.IsolationAdvice'
                SuggestedCapability = $_.Group[0].Capability
                Mode                = $Mode
                Hits                = $_.Count
                ExamplePaths        = @($_.Group.Path | Where-Object { $_ } | Select-Object -Unique -First 5)
                Rationale           = $_.Group[0].Rationale
            }
        }
    }
}


# Backward-compatible plural aliases
Set-Alias Get-MsixIsolationCapabilities Get-MsixIsolationCapability
