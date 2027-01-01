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
Assert-DaffyPublicSdk $payload
# Old recovery helpers return "invalid arguments" and would prevent uninstall.
$unlock = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($payload.Files['fc-strict-unlock.exe']))
if (!$unlock.Contains('--check-fc-strict')) { throw 'Rebuild the Windows Release with the read-only uninstall check.' }
$name = 'daffy-loong-setup.exe'
$requested = if ($OutputDir) { [IO.Path]::Combine($OutputDir, $name) }
$target = Get-DaffyReleaseTarget -Version $payload.Version -Name $name -RequestedPath $requested -CheckOnly:$CheckOnly
$stage = New-DaffyPackageStage
try {
    $result = Invoke-DaffyInstallerCompiler -Files $payload.Files -Version $payload.Version -OutputDir $stage -CompilerPath $CompilerPath -CheckOnly:$CheckOnly
    if (!$CheckOnly) {
        [IO.File]::Move($result.Setup, $target, $false)
        $result.Setup = $target
        $result
    }
} finally {
    if (!(Get-ChildItem -LiteralPath $stage -Force)) { [IO.Directory]::Delete($stage, $false) }
}
