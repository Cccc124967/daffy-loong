#requires -Version 7.0
# Common input to the Windows installer and the optional portable ZIP.
using namespace System.IO

function Find-DaffyVisualCppRedist([string[]] $Cache) {
    $patterns = @()
    if ($env:VCToolsRedistDir) {
        $patterns += "$env:VCToolsRedistDir/x64/Microsoft.VC*.CRT"
    }
    $instance = $Cache -match '^CMAKE_GENERATOR_INSTANCE:INTERNAL=.' | Select-Object -First 1
    if ($instance) {
        $patterns += ($instance.Split('=', 2)[1] + '/VC/Redist/MSVC/*/x64/Microsoft.VC*.CRT')
    }
    $patterns += "$env:ProgramFiles/Microsoft Visual Studio/*/*/VC/Redist/MSVC/*/x64/Microsoft.VC*.CRT"
    foreach ($pattern in $patterns) {
        $folder = Get-Item -Path $pattern -ErrorAction SilentlyContinue |
            Sort-Object { [version]$_.Parent.Parent.Name } -Descending | Select-Object -First 1
        if ($folder) { return $folder.FullName }
    }
    throw 'Specify -RedistDir pointing to a Visual Studio x64 Microsoft.VC*.CRT directory.'
}

function Assert-DaffyX64Binary([string] $FilePath) {
    $reader = [BinaryReader]::new([File]::OpenRead($FilePath))
    try {
        if ($reader.ReadUInt16() -ne 0x5a4d) { throw "Expected a Windows binary. $FilePath" }
        $reader.BaseStream.Position = 0x3c
        $reader.BaseStream.Position = $reader.ReadUInt32()
        if ($reader.ReadUInt32() -ne 0x4550 -or $reader.ReadUInt16() -ne 0x8664) {
            throw "Expected an x64 PE binary. $FilePath"
        }
    } finally { $reader.Dispose() }
}

function Assert-DaffyDesktopVersion($Payload) {
    $version = (Get-Item -LiteralPath $Payload.Files['daffy-loong.exe']).VersionInfo
    if ($version.ProductName -cne 'daffy-loong' -or $version.ProductVersion -cne $Payload.Version -or
        $version.FileVersion -cne "$($Payload.Version).0") {
        throw "Rebuild daffy-loong.exe for installer version $($Payload.Version)."
    }
    if ($null -eq $Payload.ReleaseRepository -or
        $version.Comments.TrimEnd() -cne "GitHub Releases $($Payload.ReleaseRepository)".TrimEnd()) {
        throw 'Rebuild daffy-loong.exe with the configured FC_RELEASE_REPOSITORY.'
    }
    if (!$Payload.ReleaseRepository) { Write-Warning 'This installer will not check GitHub for desktop updates.' }
}

function Assert-DaffyPublicSdk($Payload) {
    $cachePath = Join-Path (Split-Path -Parent $Payload.ReleaseDir) 'CMakeCache.txt'
    $cache = Get-Content -LiteralPath $cachePath -ErrorAction Stop
    if ($cache -match '^DAFFY_SAYA_KIT_ROOT:') {
        throw 'Legacy build with external FileWatch sources. Rebuild in a clean directory with JMN Public SDK.'
    }
    $roots = @($cache -cmatch '^JMN_SDK_ROOT:PATH=.')
    if ($roots.Count -ne 1) { throw 'Expected JMN_SDK_ROOT in the release build cache.' }
    $path = Join-Path $roots[0].Split('=', 2)[1] 'manifest.json'
    $digests = @($cache -cmatch '^DAFFY_JMN_MANIFEST_SHA256:INTERNAL=')
    if ($digests.Count -ne 1 -or $digests[0].Split('=', 2)[1] -ne (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash) {
        throw 'Missing or changed JMN Public SDK manifest. Rebuild in a clean directory.'
    }
    $manifest = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
    foreach ($component in 'jmnc', 'runtime') {
        if ($manifest.$component.distribution -cnotin 'public', 'public-preview' -or
            $manifest.$component.version -cne $manifest.sdk_version) {
            throw "Release packaging requires matching JMN Public SDK components ($component)."
        }
    }
    Write-Host "JMN Public SDK $($manifest.sdk_version), desktop $($Payload.Version), repository $($Payload.ReleaseRepository)"
}

function Get-DaffyPayloadItem([string] $Path, [switch] $Directory) {
    $item = Get-Item -LiteralPath $Path -ErrorAction Stop
    if ($item.Attributes -band [FileAttributes]::ReparsePoint) {
        throw "Refusing a linked payload input. $Path"
    }
    if ($Directory) {
        if (!$item.PSIsContainer) { throw "Expected a directory. $Path" }
    } elseif ($item.PSIsContainer -or !$item.Length) {
        throw "Expected a nonempty file. $Path"
    }
    return $item
}

function Get-DaffyReleaseTarget {
    param(
        [Parameter(Mandatory)] [string] $Version,
        [Parameter(Mandatory)]
        [ValidateSet('daffy-loong-setup.exe', 'daffy-loong-windows-x64.zip', 'daffy-loong-windows-x64-preview.zip')]
        [string] $Name,
        [string] $RequestedPath,
        [switch] $CheckOnly
    )
    if ($Version -notmatch '^[0-9]+\.[0-9]+\.[0-9]+\z') { throw 'Invalid release version.' }
    $root = [Path]::GetFullPath("$PSScriptRoot/../release")
    $folder = [Path]::Combine($root, $Version)
    $target = [Path]::Combine($folder, $Name)
    # Legacy output arguments can confirm the destination, never redirect it.
    if ($RequestedPath -and [Path]::GetFullPath($RequestedPath, $PWD.ProviderPath) -ne $target) {
        throw "Release output must be $target"
    }
    if (!$CheckOnly) {
        foreach ($dir in $root, $folder) {
            $null = [Directory]::CreateDirectory($dir)
            $null = Get-DaffyPayloadItem $dir -Directory
        }
        if (Test-Path -LiteralPath $target) { throw "Existing release preserved. $target" }
    }
    return $target
}

function New-DaffyPackageStage {
    $build = [Directory]::CreateDirectory([Path]::GetFullPath("$PSScriptRoot/../build"))
    $null = Get-DaffyPayloadItem $build.FullName -Directory
    $stage = Join-Path $build.FullName ("package-windows-" + [Guid]::NewGuid().ToString('N'))
    return (New-Item -ItemType Directory -Path $stage -ErrorAction Stop).FullName
}

function Get-DaffyWindowsPayload {
    [CmdletBinding()]
    param(
        [string] $ReleaseDir = "$PSScriptRoot/../build/daffy-background/Release",
        [string] $RedistDir,
        [switch] $RequireCache
    )
    $ErrorActionPreference = 'Stop'
    $ReleaseDir = (Get-DaffyPayloadItem $ReleaseDir -Directory).FullName
    $cacheFile = Join-Path (Split-Path -Parent $ReleaseDir) 'CMakeCache.txt'
    $cache = @()
    $version = ''
    $repository = $null
    if ($RequireCache -or (Test-Path -LiteralPath $cacheFile)) {
        $null = Get-DaffyPayloadItem $cacheFile
        $cache = @(Get-Content -LiteralPath $cacheFile)
        if ($RequireCache) {
            if ((Split-Path -Leaf $ReleaseDir) -ne 'Release') { throw "Expected a Release directory. $ReleaseDir" }
            $platforms = @($cache -match '^CMAKE_GENERATOR_PLATFORM:INTERNAL=.+')
            if ($platforms.Count -and ($platforms.Count -ne 1 -or $platforms[0] -notmatch '^CMAKE_GENERATOR_PLATFORM:INTERNAL=x64(,|$)')) {
                throw "Expected the x64 build platform in $cacheFile"
            }
        }
        foreach ($flag in 'DAFFY_TEST_WATCHDOG', 'DAFFY_WIN_ACCEPTANCE') {
            $values = @($cache -match "^${flag}:BOOL=")
            if ($values.Count -ne 1 -or $values[0] -notmatch "^${flag}:BOOL=(OFF|FALSE|0|NO)$") {
                throw "Expected $flag=OFF in $cacheFile"
            }
        }
        $versions = @($cache -match '^CMAKE_PROJECT_VERSION:STATIC=')
        $sources = @($cache -cmatch '^FC_RELEASE_REPOSITORY:STRING=')
        if ($sources.Count -eq 1) { $repository = $sources[0].Split('=', 2)[1] }
        if ($versions.Count -eq 1) { $version = $versions[0].Split('=', 2)[1] }
        if ($RequireCache -and $version -notmatch '^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
            throw "Expected a three-part CMAKE_PROJECT_VERSION in $cacheFile"
        }
    }
    if (!$RedistDir) { $RedistDir = Find-DaffyVisualCppRedist -Cache $cache }
    $RedistDir = (Get-DaffyPayloadItem $RedistDir -Directory).FullName
    $null = Get-DaffyPayloadItem (Join-Path $ReleaseDir 'mcp') -Directory

    # Never enumerate Release. It may also contain tests, user files or a copied core.
    $files = [ordered]@{}
    foreach ($name in 'daffy-loong.exe', 'daffy-probe.exe', 'daffy-loong-tun-service.exe', 'fc-strict-unlock.exe') {
        $files[$name] = Join-Path $ReleaseDir $name
    }
    foreach ($name in 'msvcp140.dll', 'msvcp140_atomic_wait.dll', 'vcruntime140.dll', 'vcruntime140_1.dll') {
        $files[$name] = Join-Path $RedistDir $name
    }
    foreach ($module in 'server', 'catalog', 'rpc', 'pipe', 'demo', 'board-demo') {
        $files["mcp/$module.mjs"] = Join-Path $ReleaseDir "mcp/$module.mjs"
    }
    foreach ($file in $files.Values) {
        $item = Get-DaffyPayloadItem $file
        if ($item.Extension -in '.dll', '.exe') { Assert-DaffyX64Binary $file }
    }
    [pscustomobject]@{
        Files = $files
        ReleaseDir = $ReleaseDir
        RedistDir = $RedistDir
        Version = $version
        ReleaseRepository = $repository
    }
}
