#requires -Version 7.0
# Compile one x64 setup from an existing Release. Never run it here.
[CmdletBinding()]
param(
    [string] $ReleaseDir = "$PSScriptRoot/../build/daffy-background/Release",
    [string] $RedistDir,
    [string] $CompilerPath,
    [string] $OutputDir,
    [switch] $CheckOnly
)
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/WindowsPayload.ps1"
. "$PSScriptRoot/InnoSetup.ps1"

$payload = Get-DaffyWindowsPayload -ReleaseDir $ReleaseDir -RedistDir $RedistDir -RequireCache
Assert-DaffyDesktopVersion $payload
# Release builds must use the standalone Public distribution for both the
# compiler and runtime. Keep this check outside the inert installer fixture.
$cachePath = Join-Path (Split-Path -Parent $payload.ReleaseDir) 'CMakeCache.txt'
$sdkRoot = @(Get-Content -LiteralPath $cachePath | Where-Object { $_ -cmatch '^JMN_SDK_ROOT:PATH=.' })
if ($sdkRoot.Count -ne 1) { throw 'Expected JMN_SDK_ROOT in the release build cache.' }
$sdk = $sdkRoot[0].Split('=', 2)[1]
$manifest = Get-Content -LiteralPath (Join-Path $sdk 'manifest.json') -Raw | ConvertFrom-Json
foreach ($component in 'jmnc', 'runtime') {
    if ($manifest.$component.distribution -cnotin 'public', 'public-preview') {
        throw "Release packaging requires JMN Public SDK ($component)."
    }
}
if (Select-String -LiteralPath $cachePath -Pattern '^DAFFY_SAYA_KIT_ROOT:') {
    throw 'Legacy build with external FileWatch sources. Rebuild in a clean directory with JMN Public SDK.'
}
Write-Host "JMN Public SDK $($manifest.sdk_version), desktop $($payload.Version), repository $($payload.ReleaseRepository)"
if (!$OutputDir) { $OutputDir = "$PSScriptRoot/../build/installer/$($payload.Version)" }
# Old recovery helpers return "invalid arguments" and would prevent uninstall.
$unlock = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($payload.Files['fc-strict-unlock.exe']))
if (!$unlock.Contains('--check-fc-strict')) { throw 'Rebuild the Windows Release with the read-only uninstall check.' }
Invoke-DaffyInstallerCompiler -Files $payload.Files -Version $payload.Version -OutputDir $OutputDir -CompilerPath $CompilerPath -CheckOnly:$CheckOnly
