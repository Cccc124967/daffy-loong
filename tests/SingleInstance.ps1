param([string]$Exe = "$PSScriptRoot\..\build\Release\daffy-loong.exe")

$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path -LiteralPath $Exe).Path
$mutex = $null
if ([Threading.Mutex]::TryOpenExisting('Local\FuckingClash.SingleInstance.v1', [ref]$mutex)) {
    $mutex.Dispose()
    throw 'Exit the running daffy-loong instance before running this test.'
}

if (-not ('FcInstanceTest' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class FcInstanceTest {
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out int process);
    [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr window, uint message, IntPtr w, IntPtr l);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr window);
    public static void CheckOwner(IntPtr window, int expected) {
        int process;
        if (GetWindowThreadProcessId(window, out process) == 0 || process != expected)
            throw new Exception("Lost the original window.");
    }
    public static void Post(IntPtr window, int expected, uint message, int command, int data = 0) {
        CheckOwner(window, expected);
        if (!PostMessageW(window, message, new IntPtr(command), new IntPtr(data)))
            throw new Exception("Could not post test message.");
    }
}
'@
}

function Wait-FcCondition([string]$description, [scriptblock]$condition) {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    while (-not (& $condition)) {
        if ($watch.ElapsedMilliseconds -gt 10000) { throw "Timed out waiting for $description." }
        Start-Sleep -Milliseconds 40
    }
}

function Start-FcTestCopy([string]$path) {
    $info = [Diagnostics.ProcessStartInfo]::new($path)
    $info.WorkingDirectory = $root
    $info.UseShellExecute = $false
    $info.WindowStyle = 'Hidden'
    $info.EnvironmentVariables['LOCALAPPDATA'] = $root
    $process = [Diagnostics.Process]::Start($info)
    $children.Add($process)
    return $process
}

function Set-FcTestAction([string]$action) {
    Set-Content -LiteralPath "$root\FuckingClash\ui.ini" -Encoding ascii -Value @(
        '[ui]', 'theme=light', 'text_size=standard', 'animations=false', 'renderer=software', "close_action=$action"
    )
}

function Test-FcWake {
    $other = Start-FcTestCopy $duplicate
    if (-not $other.WaitForExit(10000) -or $other.ExitCode -ne 0) { throw 'Duplicate launch did not exit cleanly.' }
    Wait-FcCondition 'the original window to return' {
        [FcInstanceTest]::CheckOwner($window, $primary.Id)
        [FcInstanceTest]::IsWindowVisible($window) -and -not [FcInstanceTest]::IsIconic($window)
    }
}

$children = [Collections.Generic.List[Diagnostics.Process]]::new()
$build = (Resolve-Path -LiteralPath "$PSScriptRoot\..\build").Path
$root = (New-Item -ItemType Directory -Path (Join-Path $build "instance-test-$([guid]::NewGuid())")).FullName
try {
    $null = New-Item -ItemType Directory -Path "$root\FuckingClash"
    Set-FcTestAction 'tray'
    $first = "$root\daffy-loong.exe"
    $null = New-Item -ItemType Directory -Path "$root\copy"
    $second = "$root\copy\daffy-loong-renamed.exe"
    Copy-Item -LiteralPath $Exe -Destination $first
    Copy-Item -LiteralPath $Exe -Destination $second
    $a = Start-FcTestCopy $first
    $b = Start-FcTestCopy $second
    Wait-FcCondition 'one launch to exit' { $a.HasExited -or $b.HasExited }
    if ($a.HasExited) { $primary = $b; $loser = $a; $duplicate = $first }
    else { $primary = $a; $loser = $b; $duplicate = $second }
    if ($loser.ExitCode -ne 0 -or $primary.HasExited) { throw 'No healthy primary after concurrent launch.' }
    Wait-FcCondition 'the main window' { $primary.Refresh(); $primary.MainWindowTitle -eq 'daffy-loong' }
    # Keep the HWND because MainWindowHandle does not find a hidden window.
    $window = $primary.MainWindowHandle
    [FcInstanceTest]::Post($window, $primary.Id, 0x0010, 0) # WM_CLOSE
    Wait-FcCondition 'minimize to tray' {
        [FcInstanceTest]::CheckOwner($window, $primary.Id)
        -not [FcInstanceTest]::IsWindowVisible($window)
    }
    Test-FcWake
    [FcInstanceTest]::Post($window, $primary.Id, 0x0112, 0xF020) # WM_SYSCOMMAND / SC_MINIMIZE
    Wait-FcCondition 'taskbar minimization' { [FcInstanceTest]::IsIconic($window) }
    Test-FcWake

    # Exercise the callback without clicking the user's desktop. The shell
    # can suppress the actual banner when Do Not Disturb is enabled.
    [FcInstanceTest]::Post($window, $primary.Id, 0x0010, 0)
    Wait-FcCondition 'hide before notification click' { -not [FcInstanceTest]::IsWindowVisible($window) }
    [FcInstanceTest]::Post($window, $primary.Id, 0x846C, 0, 0x10405) # tray_message, icon 1 / NIN_BALLOONUSERCLICK
    Wait-FcCondition 'notification click' {
        [FcInstanceTest]::CheckOwner($window, $primary.Id)
        [FcInstanceTest]::IsWindowVisible($window) -and -not [FcInstanceTest]::IsIconic($window)
    }

    Set-FcTestAction 'exit'
    Start-Sleep -Milliseconds 2600 # Dashboard reloads ui.ini every two seconds.
    [FcInstanceTest]::Post($window, $primary.Id, 0x0010, 0)
    if (-not $primary.WaitForExit(10000) -or $primary.ExitCode -ne 0) { throw 'Primary did not exit.' }
    $new = Start-FcTestCopy $duplicate
    Wait-FcCondition 'a fresh launch' { $new.Refresh(); $new.MainWindowTitle -eq 'daffy-loong' }
    [FcInstanceTest]::Post($new.MainWindowHandle, $new.Id, 0x0010, 0)
    if (-not $new.WaitForExit(10000) -or $new.ExitCode -ne 0) { throw 'Fresh instance did not exit.' }
    Write-Output 'PASS concurrent launch, renamed copy, tray wake, taskbar restore, notification callback, exit and relaunch.'
} finally {
    foreach ($process in $children) {
        if (-not $process.HasExited) { $process.Kill(); $process.WaitForExit() }
        $process.Dispose()
    }
    $resolved = (Resolve-Path -LiteralPath $root).Path
    if ((Split-Path -Parent $resolved) -eq $build -and (Split-Path -Leaf $resolved) -like 'instance-test-*') {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
