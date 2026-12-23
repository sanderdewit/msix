# =============================================================================
# Packages for the PSF tests: several Applications, other folders, other bitness
# -----------------------------------------------------------------------------
# Dot-sourced in BeforeAll by the MSIX.Psf*.Tests.ps1 files.
# The PSF files are stubs, so these tests need MakeAppx only.
# =============================================================================

. (Join-Path -Path $PSScriptRoot -ChildPath 'Build-MsixTestFixture.ps1')
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$script:HaveMakeAppx = Test-MsixFixtureToolingAvailable
$script:Dir = Join-Path -Path ([IO.Path]::GetTempPath()) -ChildPath "msix-psflayout-$([guid]::NewGuid().ToString('N').Substring(0,8))"
$script:Psf = Join-Path -Path $script:Dir -ChildPath 'psf'
$null = New-Item -ItemType Directory -Path $script:Psf -Force
foreach ($bits in 32, 64) {
    foreach ($name in "PsfLauncher$bits.exe", "PsfRuntime$bits.dll", "PsfRunDll$bits.exe",
                      "FileRedirectionFixup$bits.dll", "TraceFixup$bits.dll", "EnvVarFixup$bits.dll", "RegLegacyFixups$bits.dll") {
        Set-Content -LiteralPath (Join-Path -Path $script:Psf -ChildPath $name) -Value "stub $name"
    }
}
Set-Content -LiteralPath (Join-Path -Path $script:Psf -ChildPath 'StartingScriptWrapper.ps1') -Value 'exit 0'

function New-TestExe {
    # PE headers with a machine type and, with -ClrFlags, a .NET header.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param([ValidateSet('x64', 'x86', 'arm64')] [string]$Machine = 'x64', [int]$ClrFlags = 0)
    $b = New-Object -TypeName 'byte[]' -ArgumentList 0x400
    $set = { param($at, $bytes) [Array]::Copy($bytes, 0, $b, $at, $bytes.Length) }
    $b[0] = 0x4D; $b[1] = 0x5A; $b[0x80] = 0x50; $b[0x81] = 0x45
    & $set 0x3C ([BitConverter]::GetBytes([uint32]0x80))
    & $set 0x84 ([BitConverter]::GetBytes([uint16]@{ x64 = 0x8664; x86 = 0x014C; arm64 = 0xAA64 }[$Machine]))
    & $set 0x86 ([BitConverter]::GetBytes([uint16]1))
    & $set 0x94 ([BitConverter]::GetBytes([uint16]0xE0))
    & $set 0x98 ([BitConverter]::GetBytes([uint16]$(if ($Machine -eq 'x86') { 0x10B } else { 0x20B })))
    if ($ClrFlags) { & $set 0x168 ([BitConverter]::GetBytes([uint32]0x2000)) }
    & $set 0x180 ([BitConverter]::GetBytes([uint32]0x200))       # the only section: virtual size,
    & $set 0x184 ([BitConverter]::GetBytes([uint32]0x2000))      # address,
    & $set 0x188 ([BitConverter]::GetBytes([uint32]0x200))       # raw size,
    & $set 0x18C ([BitConverter]::GetBytes([uint32]0x200))       # raw offset
    & $set 0x210 ([BitConverter]::GetBytes([uint32]$ClrFlags))
    return , $b
}

function New-TestPackage {
    # -App: @{ Id; Exe; Bytes }. An App without Exe runs in another package.
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '')]
    param([string]$Name, [hashtable[]]$App, [hashtable[]]$File = @(), [string]$Architecture = 'x64')
    $appXml = foreach ($a in $App) {
        "<Application Id=`"$($a.Id)`" Executable=`"$($a.Exe)`" EntryPoint=`"Windows.FullTrustApplication`">" +
        "<uap:VisualElements DisplayName=`"$($a.Id)`" Description=`"x`" BackgroundColor=`"transparent`" Square150x150Logo=`"Assets\logo.png`" Square44x44Logo=`"Assets\logo.png`" /></Application>"
    }
    $manifest = @"
<?xml version="1.0" encoding="utf-8"?>
<Package xmlns="http://schemas.microsoft.com/appx/manifest/foundation/windows10"
     xmlns:uap="http://schemas.microsoft.com/appx/manifest/uap/windows10"
     xmlns:rescap="http://schemas.microsoft.com/appx/manifest/foundation/windows10/restrictedcapabilities"
     IgnorableNamespaces="uap rescap">
  <Identity Name="Psf.Layout" Publisher="CN=Psf Layout" Version="1.0.0.0" ProcessorArchitecture="$Architecture" />
  <Properties><DisplayName>Psf.Layout</DisplayName><PublisherDisplayName>Test</PublisherDisplayName><Logo>Assets\logo.png</Logo></Properties>
  <Dependencies><TargetDeviceFamily Name="Windows.Desktop" MinVersion="10.0.17763.0" MaxVersionTested="10.0.19041.0" /></Dependencies>
  <Resources><Resource Language="en-us" /></Resources>
  <Applications>$($appXml -join '')</Applications>
  <Capabilities><rescap:Capability Name="runFullTrust" /></Capabilities>
</Package>
"@
    $exes = foreach ($a in $App) { @{ Path = $a.Exe; Bytes = $(if ($a.Bytes) { $a.Bytes } else { New-TestExe }) } }
    $package = Join-Path -Path $script:Dir -ChildPath "$Name.msix"
    $fx = New-MsixTestFixture -OutputPath $package -ManifestXml $manifest -Executable $App[0].Exe -Files (@($exes) + $File)
    Remove-Item -LiteralPath $fx.StagingFolder -Recurse -Force
    return $package
}

function Read-TestPackage {
    # Files: the package's paths. Exe: Application Id -> Executable. Text: path -> content of the .json and .ps1 files.
    param([string]$Path)
    $zip = [IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $result = @{ Files = @(); Exe = [ordered]@{}; Text = @{}; Config = $null; ConfigPath = $null }
        # Sorted: MakeAppx packs on several threads, so the order in the package differs per run.
        foreach ($entry in @($zip.Entries | Sort-Object -Property FullName)) {
            $name = [Uri]::UnescapeDataString($entry.FullName).Replace('/', '\')
            if ($name -match '^(?:\[Content_Types\]\.xml|AppxBlockMap\.xml|AppxMetadata\\)') { continue }
            $result.Files += $name
            if ($name -notmatch '(?:\.json|\.ps1|^AppxManifest\.xml)$') { continue }
            $reader = New-Object -TypeName IO.StreamReader -ArgumentList $entry.Open()
            try { $result.Text[$name] = $reader.ReadToEnd() } finally { $reader.Dispose() }
        }
        [xml]$manifest = $result.Text['AppxManifest.xml'].TrimStart([char]0xFEFF)
        foreach ($a in @($manifest.Package.Applications.Application)) { $result.Exe[$a.Id] = $a.Executable }
        foreach ($name in @($result.Text.Keys | Where-Object { $_ -match '(?:^|\\)config\.json$' })) {
            $json = $result.Text[$name] | ConvertFrom-Json
            if ($json.PSObject.Properties['processes']) { $result.Config = $json; $result.ConfigPath = $name }
        }
        return $result
    } finally { $zip.Dispose() }
}

function Add-TestPsf {
    param([string]$Path, [hashtable[]]$Fixups = @(), [hashtable]$With = @{})
    Add-MsixPsfV2 -PackagePath $Path -Fixups $Fixups -PsfSourcePath $script:Psf -SkipSigning @With
}

$script:Redirect = { param($base = 'logs', $pattern = '.*\.log') New-MsixPsfFileRedirectionConfig -Base $base -Patterns $pattern }
