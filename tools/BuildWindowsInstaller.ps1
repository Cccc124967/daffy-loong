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
if (!$OutputDir) { $OutputDir = "$PSScriptRoot/../build/installer/$($payload.Version)" }
# Old recovery helpers return "invalid arguments" and would prevent uninstall.
$unlock = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($payload.Files['fc-strict-unlock.exe']))
if (!$unlock.Contains('--check-fc-strict')) { throw 'Rebuild the Windows Release with the read-only uninstall check.' }
Invoke-DaffyInstallerCompiler -Files $payload.Files -Version $payload.Version -OutputDir $OutputDir -CompilerPath $CompilerPath -CheckOnly:$CheckOnly
