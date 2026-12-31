#requires -Version 7.0
# Shared compiler adapter. Production and isolated lifecycle tests compile the same .iss.
using namespace System.IO

function Find-DaffyInnoCompiler([string] $CompilerPath) {
    $candidates = @($CompilerPath)
    if (!$CompilerPath) {
        $candidates = @(
            $env:DAFFY_ISCC
            "$PSScriptRoot/../build/installer-tools/Inno7/ISCC.exe"
            "$env:ProgramFiles/Inno Setup 7/ISCC.exe"
            "$env:LOCALAPPDATA/Programs/Inno Setup 7/ISCC.exe"
            "$env:ProgramFiles/Inno Setup 7 (x64)/ISCC.exe"
            "$env:LOCALAPPDATA/Programs/Inno Setup 7 (x64)/ISCC.exe"
        )
        $command = Get-Command ISCC.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($command) { $candidates += $command.Source }
    }
    foreach ($candidate in $candidates) {
        if (!$candidate -or !(Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        $compiler = Get-Item -LiteralPath $candidate
        # ISCC.exe itself can report 0.0.0.0. The .iss requires the x64
        # SetupArchitecture directive from Inno Setup 7.
        if ($compiler.Name -ne 'ISCC.exe') { continue }
        if (!(Test-Path -LiteralPath (Join-Path $compiler.DirectoryName 'Languages/ChineseSimplified.isl'))) {
            throw 'Inno Setup 7 must include Languages/ChineseSimplified.isl.'
        }
        return $compiler.FullName
    }
    throw 'Provide Inno Setup 7 using -CompilerPath <path to ISCC.exe> or DAFFY_ISCC.'
}

function Invoke-DaffyInstallerCompiler {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)] [System.Collections.IDictionary] $Files,
        [Parameter(Mandatory)] [string] $Version,
        [Parameter(Mandatory)] [string] $OutputDir,
        [string] $CompilerPath,
        [switch] $CheckOnly,
        [string] $FixtureRoot
    )
    $ErrorActionPreference = 'Stop'
    $compiler = Find-DaffyInnoCompiler $CompilerPath
    if ($Version -notmatch '^\d+\.\d+\.\d+$' -or ($Version.Split('.') | Where-Object { [int]$_ -gt 65535 })) {
        throw "Not a Windows installer version: $Version"
    }
    $script = (Get-Item -LiteralPath "$PSScriptRoot/../installer/windows/daffy-loong.iss").FullName
    $output = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputDir)
    $target = Join-Path $output 'daffy-loong-setup.exe'
    if (!$CheckOnly -and (Test-Path -LiteralPath $target)) { throw "Choose an unused -OutputDir. Existing installer: $target" }
    $null = [Directory]::CreateDirectory($output)
    $run = [Guid]::NewGuid().ToString('N')
    # Even a compiler pass with output disabled can clean prior files of the
    # same name. Never give ISCC the actual distribution directory.
    $scratch = Join-Path $output "iscc-$run"
    $include = Join-Path $scratch 'payload.iss'
    $compiled = Join-Path $scratch 'daffy-loong-setup.exe'
    $hashKeys = @{
        'fc-strict-unlock.exe'           = 'UnlockHash'
        'daffy-loong-tun-service.exe'    = 'ServiceHash'
        'msvcp140.dll'                   = 'MsvcpHash'
        'msvcp140_atomic_wait.dll'       = 'AtomicWaitHash'
        'vcruntime140.dll'               = 'RuntimeHash'
        'vcruntime140_1.dll'             = 'Runtime1Hash'
    }
    $lines = foreach ($name in $Files.Keys) {
        $source = [Path]::GetFullPath($Files[$name])
        if ($name -cnotmatch '^(mcp/)?[A-Za-z0-9._-]+\.(exe|dll|mjs)$' -or
            [Path]::GetFileName($source) -cne [Path]::GetFileName($name) -or
            $source -match '[{}"\r\n*?]' -or $name -match 'mihomo|tests?\.') {
            throw "Unexpected installer input: $name"
        }
        if ($hashKeys.ContainsKey($name)) {
            '#define {0} "{1}"' -f $hashKeys[$name], (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
        }
        $dest = if ($name.StartsWith('mcp/')) { '{app}\mcp' } else { '{app}' }
        'Source: "{0}"; DestDir: "{1}"; Flags: ignoreversion' -f $source, $dest
    }
    $arguments = @('-ni', "-dPayloadInclude=$include", "-dAppSemVer=$Version", "-o$scratch")
    if ($CheckOnly) { $arguments += '-o-' }
    if ($FixtureRoot) {
        if ($FixtureRoot -notmatch '\\build\\installer-test-[0-9a-f]{32}$' -or $FixtureRoot -match '[{}"\r\n]') {
            throw 'Expected an isolated test directory under build.'
        }
        $arguments += @("-dFixtureRoot=$FixtureRoot", "-dFixtureId=$([Path]::GetFileName($FixtureRoot))")
    }
    $null = New-Item -ItemType Directory -Path $scratch
    try {
        [File]::WriteAllLines($include, [string[]]$lines, [Text.UTF8Encoding]::new($true))
        $compilerLog = & $compiler @arguments $script 2>&1
        $compilerExit = $LASTEXITCODE
        $compilerLog | ForEach-Object { Write-Verbose $_ }
        if ($compilerExit -ne 0) { throw ($compilerLog | Select-Object -Last 18 | Out-String) }
        $compilerLog | Where-Object { $_ -match '^Warning:' } | ForEach-Object { Write-Warning $_ }
        if (!$CheckOnly) {
            Assert-DaffyX64Binary $compiled
            $image = Get-Item -LiteralPath $compiled
            if ($image.VersionInfo.FileVersion.Trim() -ne "$Version.0") { throw "Unexpected installer version $($image.VersionInfo.FileVersion)" }
            if ($image.Length -gt 128MB) { throw 'Setup exceeds the 128 MiB desktop update limit.' }
            [File]::Move($compiled, $target, $false)
        }
    } finally {
        if (Test-Path -LiteralPath $include) { Remove-Item -LiteralPath $include }
        if (!(Get-ChildItem -LiteralPath $scratch -Force)) { [Directory]::Delete($scratch, $false) }
    }
    if (!$CheckOnly) {
        $image = Get-Item -LiteralPath $target
        [pscustomobject]@{
            Setup = $target
            Version = $Version
            Bytes = $image.Length
            SHA256 = (Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash
            Files = $Files.Count
        }
    }
}
