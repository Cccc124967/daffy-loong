#requires -Version 7.0
# Isolated Windows packaging tests. Fixtures contain only headers and text.
using namespace System.IO

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. "$PSScriptRoot/../tools/WindowsPayload.ps1"

function Assert-PayloadRejected([string] $Reason, [scriptblock] $Check) {
    try { $null = & $Check }
    catch {
        if ($_.Exception.Message -notmatch $Reason) { throw }
        return
    }
    throw "Expected the payload check to fail with $Reason"
}

$build = [Directory]::CreateDirectory([Path]::GetFullPath("$PSScriptRoot/../build"))
if ($build.Attributes -band [FileAttributes]::ReparsePoint) { throw "Linked build directory. $build" }
$name = 'windows-payload-' + [Guid]::NewGuid().ToString('N')
$root = New-Item -ItemType Directory -Path (Join-Path $build.FullName $name)
try {
    # Load a copy from a disposable project so tests never touch real packages.
    & {
        $project = [Directory]::CreateDirectory((Join-Path $root.FullName 'test project')).FullName
        $tools = [Directory]::CreateDirectory((Join-Path $project 'tools')).FullName
        Copy-Item -LiteralPath "$PSScriptRoot/../tools/WindowsPayload.ps1" -Destination $tools
        . "$tools/WindowsPayload.ps1"
        $output = Join-Path $project 'release'
        $folder = Join-Path $output '1.2.3'
        $name = 'daffy-loong-setup.exe'
        $null = Get-DaffyReleaseTarget '1.2.3' $name -CheckOnly
        if (Test-Path -LiteralPath $output) { throw 'CheckOnly created a release directory' }
        $stage = New-DaffyPackageStage
        if ([Path]::GetDirectoryName($stage) -ne (Join-Path $project 'build')) { throw 'Unexpected staging area' }
        Assert-PayloadRejected 'Invalid release version' { Get-DaffyReleaseTarget '../1.2.3' $name }
        Assert-PayloadRejected 'Release output' { Get-DaffyReleaseTarget '1.2.3' $name (Join-Path $stage $name) }
        Assert-PayloadRejected 'Release output' { Get-DaffyReleaseTarget '1.2.3' $name "$folder/../1.2.4/$name" }
        $null = New-Item -ItemType Junction -Path $output -Target $stage
        try { Assert-PayloadRejected 'linked payload' { Get-DaffyReleaseTarget '1.2.3' $name } }
        finally { Remove-Item -LiteralPath $output }
        $null = [Directory]::CreateDirectory($output)
        $null = New-Item -ItemType Junction -Path $folder -Target $stage
        try { Assert-PayloadRejected 'linked payload' { Get-DaffyReleaseTarget '1.2.3' $name } }
        finally { Remove-Item -LiteralPath $folder }
        if (Get-ChildItem -LiteralPath $stage -Force) { throw 'Output escaped via a junction' }
        foreach ($file in $name, 'daffy-loong-windows-x64.zip', 'daffy-loong-windows-x64-preview.zip') {
            $expected = Join-Path $folder $file
            if ((Get-DaffyReleaseTarget '1.2.3' $file) -cne $expected -or
                (Get-DaffyReleaseTarget '1.2.3' $file $expected) -cne $expected) { throw 'Unexpected package location' }
            [File]::WriteAllText($expected, 'preserve')
            Assert-PayloadRejected 'Existing release preserved' { Get-DaffyReleaseTarget '1.2.3' $file }
            $null = Get-DaffyReleaseTarget '1.2.3' $file -CheckOnly
            if ([File]::ReadAllText($expected) -cne 'preserve') { throw 'Release was modified' }
        }
    }

    $release = [Directory]::CreateDirectory((Join-Path $root.FullName 'Release')).FullName
    $crt = [Directory]::CreateDirectory((Join-Path $root.FullName 'CRT')).FullName
    $mcp = [Directory]::CreateDirectory((Join-Path $release 'mcp')).FullName
    $options = @{ ReleaseDir = $release; RedistDir = $crt }
    $exes = 'daffy-loong.exe', 'daffy-probe.exe', 'daffy-loong-tun-service.exe', 'fc-strict-unlock.exe'
    $dlls = 'msvcp140.dll', 'msvcp140_atomic_wait.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'
    $modules = 'mcp/server.mjs', 'mcp/catalog.mjs', 'mcp/rpc.mjs', 'mcp/pipe.mjs', 'mcp/demo.mjs', 'mcp/board-demo.mjs'
    $expected = $exes + $dlls + $modules
    $header = [byte[]]::new(72)
    $header[0], $header[1] = 0x4d, 0x5a
    $header[60] = 64
    $header[64], $header[65] = 0x50, 0x45
    $header[68], $header[69] = 0x64, 0x86
    foreach ($file in $exes) { [File]::WriteAllBytes((Join-Path $release $file), $header) }
    foreach ($file in $dlls) { [File]::WriteAllBytes((Join-Path $crt $file), $header) }
    foreach ($file in $modules) { [File]::WriteAllText((Join-Path $release $file), '// fixture') }
    foreach ($extra in 'mihomo.exe', 'ProfileSyncTests.exe', 'preview.ini', 'mcp/extra.mjs') {
        [File]::WriteAllBytes((Join-Path $release $extra), $header)
    }
    $cacheFile = Join-Path $root.FullName 'CMakeCache.txt'
    $cache = @(
        'CMAKE_PROJECT_VERSION:STATIC=1.2.3', 'CMAKE_GENERATOR_PLATFORM:INTERNAL=x64',
        'FC_RELEASE_REPOSITORY:STRING=Example-Org/App_test',
        'DAFFY_TEST_WATCHDOG:BOOL=OFF', 'DAFFY_WIN_ACCEPTANCE:BOOL=OFF'
    )
    $zip = Get-DaffyWindowsPayload @options
    Assert-PayloadRejected 'CMakeCache.txt' { Get-DaffyWindowsPayload @options -RequireCache }
    [File]::WriteAllLines($cacheFile, $cache)
    $setup = Get-DaffyWindowsPayload @options -RequireCache
    if ($setup.ReleaseRepository -cne 'Example-Org/App_test') { throw 'Unexpected GitHub repository' }
    Assert-PayloadRejected 'Rebuild daffy-loong' { Assert-DaffyDesktopVersion $setup }
    if ($setup.Version -cne '1.2.3' -or $setup.RedistDir -ne $crt -or $setup.ReleaseDir -ne $release) {
        throw 'Unexpected installer metadata'
    }
    foreach ($payload in $zip, $setup) {
        if ($payload.Files -isnot [Collections.Specialized.OrderedDictionary] -or
            ($payload.Files.Keys -join '|') -cne ($expected -join '|')) { throw 'Wrong manifest' }
        foreach ($file in $expected) {
            $source = if ($file -in $dlls) { $crt } else { $release }
            if ($payload.Files[$file] -ne (Join-Path $source $file)) { throw "Wrong source for $file" }
        }
    }

    # Only a synthetic manifest is needed to check the SDK selected at configure time.
    $sdk = [Directory]::CreateDirectory((Join-Path $root.FullName 'fixture SDK')).FullName
    $manifestFile = Join-Path $sdk 'manifest.json'
    $manifest = @{
        sdk_version = '0.6.3'
        jmnc = @{ version = '0.6.3'; distribution = 'public-preview' }
        runtime = @{ version = '0.6.3'; distribution = 'public-preview' }
    }
    Assert-PayloadRejected 'JMN_SDK_ROOT' { Assert-DaffyPublicSdk $setup }
    foreach ($component in 'jmnc', 'runtime', '') {
        if ($component) { $manifest[$component].distribution = 'private' }
        [File]::WriteAllText($manifestFile, ($manifest | ConvertTo-Json -Depth 3))
        $hash = (Get-FileHash -LiteralPath $manifestFile -Algorithm SHA256).Hash.ToLowerInvariant()
        $sdkCache = $cache + "JMN_SDK_ROOT:PATH=$sdk" + "DAFFY_JMN_MANIFEST_SHA256:INTERNAL=$hash"
        [File]::WriteAllLines($cacheFile, $sdkCache)
        if ($component) {
            Assert-PayloadRejected 'Public' { Assert-DaffyPublicSdk $setup }
            $manifest[$component].distribution = 'public-preview'
        }
    }
    $null = Assert-DaffyPublicSdk $setup
    [File]::WriteAllLines($cacheFile, ($sdkCache + 'DAFFY_SAYA_KIT_ROOT:PATH='))
    Assert-PayloadRejected 'Legacy' { Assert-DaffyPublicSdk $setup }
    [File]::WriteAllLines($cacheFile, $sdkCache)
    [File]::AppendAllText($manifestFile, ' ')
    Assert-PayloadRejected 'manifest' { Assert-DaffyPublicSdk $setup }
    [File]::WriteAllLines($cacheFile, $cache)

    foreach ($flag in 'DAFFY_TEST_WATCHDOG', 'DAFFY_WIN_ACCEPTANCE') {
        [File]::WriteAllLines($cacheFile, ($cache -replace "${flag}:BOOL=OFF", "${flag}:BOOL=ON"))
        Assert-PayloadRejected "$flag=OFF" { Get-DaffyWindowsPayload @options -RequireCache }
        Assert-PayloadRejected "$flag=OFF" { Get-DaffyWindowsPayload @options }
        [File]::WriteAllLines($cacheFile, ($cache + "${flag}:BOOL=OFF"))
        Assert-PayloadRejected "$flag=OFF" { Get-DaffyWindowsPayload @options -RequireCache }
    }
    [File]::WriteAllLines($cacheFile, ($cache -replace '1\.2\.3', 'bad'))
    Assert-PayloadRejected 'CMAKE_PROJECT_VERSION' { Get-DaffyWindowsPayload @options -RequireCache }
    [File]::WriteAllLines($cacheFile, ($cache -replace 'x64', 'ARM64'))
    Assert-PayloadRejected 'x64 build' { Get-DaffyWindowsPayload @options -RequireCache }
    [File]::WriteAllLines($cacheFile, $cache)
    Assert-PayloadRejected 'Release directory' { Get-DaffyWindowsPayload -ReleaseDir $crt -RedistDir $crt -RequireCache }

    $binary = Join-Path $release 'daffy-probe.exe'
    $x86 = $header.Clone()
    $x86[68], $x86[69] = 0x4c, 1
    [File]::WriteAllBytes($binary, $x86)
    Assert-PayloadRejected 'x64 PE' { Get-DaffyWindowsPayload @options -RequireCache }
    [File]::WriteAllBytes($binary, $header)
    $module = Join-Path $mcp 'server.mjs'
    [File]::WriteAllText($module, '')
    Assert-PayloadRejected 'nonempty file' { Get-DaffyWindowsPayload @options -RequireCache }
    Remove-Item -LiteralPath $module
    Assert-PayloadRejected 'server\.mjs' { Get-DaffyWindowsPayload @options -RequireCache }

    # Junctions exercise the same reparse-point guard without symlink privileges.
    $null = New-Item -ItemType Junction -Path $module -Target $crt
    try { Assert-PayloadRejected 'linked payload input' { Get-DaffyWindowsPayload @options -RequireCache } }
    finally { Remove-Item -LiteralPath $module }
    Write-Output 'PASS Windows release paths, existing files, payload allowlist, cache flags, version, platform, binaries, modules and links'
} finally {
    $target = Get-Item -LiteralPath $root.FullName
    if ($target.Parent.FullName -ne $build.FullName -or $target.Name -cne $name -or
        ($target.Attributes -band [FileAttributes]::ReparsePoint)) { throw "Unexpected test directory. $target" }
    Remove-Item -LiteralPath $target.FullName -Recurse -Force
}
