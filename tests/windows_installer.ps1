#requires -Version 7.0
# Lifecycle test of the installer script. A non-elevating fixture embeds text
# instead of application files and never registers, launches or removes a service.
using namespace System.IO
[CmdletBinding()]
param(
    [string] $CompilerPath,
    [string] $ReleaseDir = "$PSScriptRoot/../build/daffy-background/Release",
    [string] $RedistDir
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. "$PSScriptRoot/../tools/WindowsPayload.ps1"
. "$PSScriptRoot/../tools/InnoSetup.ps1"

function Invoke-Fixture([string] $Path, [string] $Step, [string[]] $Options = @(), [switch] $ShouldFail,
                        [Threading.EventWaitHandle] $Ready) {
    if ($Path -notin @("$root\daffy-loong-setup.exe", "$defaultDir\unins000.exe", "$chosen\unins000.exe")) {
        throw 'Not a test binary'
    }
    $log = "$root\$Step.log"
    $flags = @('/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', '/SP-', ('/LOG="' + $log + '"')) + $Options
    $desktop = if ($Ready) { [Threading.Mutex]::new($false, "Local\daffy-loong.fixture.$leaf") }
    try {
        $process = Start-Process -FilePath $Path -WorkingDirectory $root -WindowStyle Hidden -ArgumentList $flags -Wait:(!$Ready) -PassThru
        if ($Ready) {
            if (!$Ready.WaitOne(30000)) { throw "Setup did not request app exit. Inspect $log" }
            if (!$ShouldFail) { $null = $permit.Set() }
            # Delay the fixture desktop's exit after acknowledgement. The installer
            # must wait for the actual mutex to disappear before changing files.
            Start-Sleep -Milliseconds 500
            if ($process.HasExited -or [File]::ReadAllText("$chosen\daffy-loong.exe") -cne 'old app') {
                throw "Setup did not wait for the desktop to exit. Inspect $log"
            }
        }
    } finally { if ($desktop) { $desktop.Dispose() } }
    if ($Ready -and !$process.WaitForExit(70000)) { throw "Update did not finish. Inspect $log" }
    if (($process.ExitCode -eq 0) -eq [bool]$ShouldFail) {
        throw "Unexpected code $($process.ExitCode) in $Step. Inspect $log"
    }
    Write-Host "$Step passed (exit $($process.ExitCode))"
}

function Assert-Files([string] $InstallDir = $chosen) {
    if (!(Get-Acl -LiteralPath $InstallDir).AreAccessRulesProtected) { throw 'Inherited application permissions' }
    foreach ($name in $files.Keys) {
        if ([File]::ReadAllText((Join-Path $InstallDir $name)) -cne "Inert data for $name") {
            throw "Wrong file contents for $name"
        }
    }
    if (!(Test-Path -LiteralPath "$InstallDir\unins000.exe")) { throw 'Expected an uninstaller' }
}

$manifest = Get-DaffyWindowsPayload -ReleaseDir $ReleaseDir -RedistDir $RedistDir -RequireCache
$build = [Directory]::CreateDirectory([Path]::GetFullPath("$PSScriptRoot/../build"))
if ($build.Attributes -band [FileAttributes]::ReparsePoint) { throw 'Linked build directory' }
$leaf = 'installer-test-' + [Guid]::NewGuid().ToString('N')
$root = (New-Item -ItemType Directory -Path (Join-Path $build.FullName $leaf)).FullName
$defaultDir = "$root\daffy-loong"
$chosen = "$root\自选 目录\daffy-loong"
$uninstaller = "$chosen\unins000.exe"
$null = [Directory]::CreateDirectory("$root\dummy\mcp")
$files = [ordered]@{}
foreach ($name in $manifest.Files.Keys) {
    $files[$name] = Join-Path $root "dummy/$name"
    [File]::WriteAllText($files[$name], "Inert data for $name")
}
$result = Invoke-DaffyInstallerCompiler -Files $files -Version '1.2.3' -OutputDir $root -FixtureRoot $root -CompilerPath $CompilerPath
$setup = $result.Setup
Invoke-DaffyInstallerCompiler -Files $files -Version '1.2.3' -OutputDir $root -FixtureRoot $root -CompilerPath $CompilerPath -CheckOnly
if ((Get-FileHash -LiteralPath $setup).Hash -ne $result.SHA256) { throw 'Check-only compilation changed an existing installer' }
Invoke-Fixture $setup badpath @('/DIR="' + $root + '\other"') -ShouldFail
if (Test-Path -LiteralPath "$root\other") { throw 'Allowed an unrelated directory name' }
$occupied = [Directory]::CreateDirectory("$root\occupied\daffy-loong").FullName
[File]::WriteAllText("$occupied\personal.ini", 'preserve')
Invoke-Fixture $setup occupied @('/DIR="' + $occupied + '"') -ShouldFail
if ([File]::ReadAllText("$occupied\personal.ini") -cne 'preserve' -or
    @(Get-ChildItem -LiteralPath $occupied -Force).Count -ne 1) { throw 'Touched an occupied folder' }
$longDir = "$root\" + ('x' * [Math]::Max(1, 240 - $defaultDir.Length - 1)) + '\daffy-loong'
Invoke-Fixture $setup toolong @('/DIR="' + $longDir + '"') -ShouldFail
if (Test-Path -LiteralPath $longDir) { throw 'Created an oversized install path' }
# Keep both sides of this junction inside the fresh fixture, even on failure.
$target = [Directory]::CreateDirectory("$root\link-target").FullName
$junction = New-Item -ItemType Junction -Path "$root\linked" -Target $target
try {
    Invoke-Fixture $setup linkedparent @('/DIR="' + $junction.FullName + '\daffy-loong"') -ShouldFail
    if (Get-ChildItem -LiteralPath $target -Force) { throw 'Wrote through a linked parent' }
} finally { [Directory]::Delete($junction.FullName, $false) }
Invoke-Fixture $setup downgrade @('/FixtureVersion=1.2.4') -ShouldFail
$instance = [Threading.Mutex]::new($false, "Local\daffy-loong.fixture.$leaf")
try {
    Invoke-Fixture $setup running -ShouldFail
} finally { $instance.Dispose() }
# The fixture uses an inert text file instead of HKLM InstallLocation.
Invoke-Fixture $setup defaultinstall
Assert-Files $defaultDir
[File]::WriteAllText("$root\installed.txt", $defaultDir + '\', [Text.Encoding]::UTF8)
Invoke-Fixture "$defaultDir\unins000.exe" defaultuninstall
if (([File]::ReadAllLines("$root\events.txt") -join ',') -ne '--check-fc-strict,--uninstall' -or
    (Test-Path -LiteralPath $defaultDir)) { throw 'Default uninstall incomplete' }
[File]::Delete("$root\installed.txt")
[File]::Delete("$root\events.txt")

Invoke-Fixture $setup install @('/LANG=zh', ('/DIR="' + $chosen + '"'))
Assert-Files
[File]::WriteAllText("$root\installed.txt", $chosen + '\', [Text.Encoding]::UTF8)
$otherDir = "$root\elsewhere\daffy-loong"
$moveOption = '/DIR="' + $otherDir + '"'
Invoke-Fixture $setup movedrepair @('/FixtureVersion=1.2.3', $moveOption) -ShouldFail
if (Test-Path -LiteralPath $otherDir) { throw 'Repair changed the installation directory' }
Assert-Files
$instance = [Threading.Mutex]::new($false, "Local\daffy-loong.fixture.$leaf")
try {
    Invoke-Fixture $uninstaller uninstallrunning -ShouldFail
} finally { $instance.Dispose() }
Assert-Files
[File]::WriteAllText("$chosen\personal.ini", 'preserve')
[File]::WriteAllText("$chosen\mcp\personal.txt", 'preserve')
$nonce = [Guid]::NewGuid().ToString('N').ToUpperInvariant()
$update = @("/DAFFYUPDATE=$nonce", '/FixtureInteractive=1')
Invoke-Fixture $setup expired $update -ShouldFail
$ready = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, "Local\daffy-loong.Update.$nonce")
$permit = [Threading.EventWaitHandle]::new($false, [Threading.EventResetMode]::ManualReset, "Local\daffy-loong.Permit.$nonce")
try {
    Invoke-Fixture $setup silentupdate @("/DAFFYUPDATE=$nonce") -ShouldFail
    Invoke-Fixture $setup duplicate ($update + "/DAFFYUPDATE=$nonce") -ShouldFail
    Invoke-Fixture $setup malformed @('/DAFFYUPDATE=1', '/FixtureInteractive=1') -ShouldFail
    Invoke-Fixture $setup badupdatepath ($update + ('/DIR="' + $root + '\other"')) -ShouldFail
    Invoke-Fixture $setup movedupdate ($update + '/FixtureVersion=1.2.2' + $moveOption) -ShouldFail
    if (Test-Path -LiteralPath $otherDir) { throw 'Update changed the installation directory' }
    Invoke-Fixture $setup brokenversion ($update + '/FixtureVersion=invalid') -ShouldFail
    Invoke-Fixture $setup equalversion ($update + '/FixtureVersion=1.2.3') -ShouldFail
    Invoke-Fixture $setup oldupdate ($update + '/FixtureVersion=1.2.4') -ShouldFail
    if ($ready.WaitOne(0)) { throw 'A rejected update requested app exit' }
    Assert-Files
    [File]::WriteAllText("$chosen\daffy-loong.exe", 'old app')
    Invoke-Fixture $setup blocked ($update + '/FixtureVersion=1.2.2') -Ready $ready -ShouldFail
    if ([File]::ReadAllText("$chosen\daffy-loong.exe") -cne 'old app') { throw 'Manual exit was mistaken for approval' }
    $null = $ready.Reset()
    Invoke-Fixture $setup update ($update + '/FixtureVersion=1.2.2') -Ready $ready
    Assert-Files
    if (Test-Path -LiteralPath "$root\events.txt") { throw 'Updating unexpectedly invoked a helper' }
} finally { $ready.Dispose(); $permit.Dispose() }
[File]::WriteAllText("$chosen\fc-strict-unlock.exe", 'modified')
Invoke-Fixture $uninstaller damaged -ShouldFail
if (Test-Path -LiteralPath "$root\events.txt") { throw 'A modified helper was called' }
Invoke-Fixture $setup repair @('/FixtureVersion=1.2.3','/LANG=en')
Assert-Files
[File]::WriteAllText("$root\locked", '1')
Invoke-Fixture $uninstaller locked -ShouldFail
Assert-Files
if ([File]::ReadAllText("$root\events.txt").Trim() -ne '--check-fc-strict') { throw 'Unexpected action with protection active' }
Remove-Item -LiteralPath "$root\locked"
[File]::WriteAllText("$root\unknown", '1')
Invoke-Fixture $uninstaller unknown -ShouldFail
Assert-Files
Remove-Item -LiteralPath "$root\unknown"
[File]::WriteAllText("$root\busy", '1')
Invoke-Fixture $uninstaller busy -ShouldFail
Assert-Files
Remove-Item -LiteralPath "$root\busy"
Invoke-Fixture $uninstaller uninstall
$events = [File]::ReadAllLines("$root\events.txt") -join ','
if ($events -ne '--check-fc-strict,--check-fc-strict,--check-fc-strict,--uninstall,--check-fc-strict,--uninstall') { throw "Bad sequence $events" }
foreach ($file in $files.Keys) {
    if (Test-Path -LiteralPath (Join-Path $chosen $file)) { throw "Left behind $file" }
}
foreach ($extra in 'personal.ini','mcp/personal.txt') {
    if ([File]::ReadAllText((Join-Path $chosen $extra)) -ne 'preserve') { throw "Lost user data $extra" }
}
if (Test-Path -LiteralPath $uninstaller) { throw 'Uninstall did not finish' }
[File]::Delete("$root\installed.txt")
# Avoid leaving a second, inert setup with the same name as the deliverable.
# Keep small logs for diagnosis. The only remaining files in the chosen folder are our two
# deliberately unmanaged test records.
$resolved = Get-Item -LiteralPath $root
if ($resolved.Parent.FullName -ne $build.FullName -or $resolved.Name -ne $leaf -or
    ($resolved.Attributes -band [FileAttributes]::ReparsePoint)) { throw 'Unsafe fixture path' }
Remove-Item -LiteralPath $setup
Write-Host "PASS isolated default/custom paths, update handoff, repair, refusal and uninstall. Preserved user files. $root"
