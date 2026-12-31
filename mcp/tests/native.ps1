# Standalone x64 build. Also works outside a VS developer shell.
param(
    [string]$Jmn = $env:JMN_SDK_ROOT,
    [string]$VcTools = $env:VCToolsInstallDir,
    [string]$WindowsKit = "$([Environment]::GetFolderPath('ProgramFilesX86'))\Windows Kits\10",
    [switch]$BuildOnly
)
$ErrorActionPreference = 'Stop'
if (!$Jmn) { throw 'Supply -Jmn <JMN Public SDK root> or set JMN_SDK_ROOT.' }
if (!$VcTools) {
    $vc = Get-ChildItem "$env:ProgramFiles\Microsoft Visual Studio\*\*\VC\Tools\MSVC\*" -Directory |
        Sort-Object { [version]$_.Name } -Descending | Select-Object -First 1
    $VcTools = $vc.FullName
}
$version = (Get-ChildItem "$WindowsKit\Include" -Directory | Sort-Object { [version]$_.Name } -Descending |
    Select-Object -First 1).Name
$win = "$WindowsKit\Include\$version"
$root = (Resolve-Path -LiteralPath "$PSScriptRoot\..").Path
$build = Join-Path $root '.build'
$old = @{}
foreach ($key in 'TEMP','TMP','PATH','INCLUDE','LIB','CL','_CL_','LINK','_LINK_','NODE_DISABLE_COMPILE_CACHE') {
    $old[$key] = [Environment]::GetEnvironmentVariable($key)
}
Push-Location -LiteralPath $root
try {
    New-Item -Path $build -ItemType Directory -Force | Out-Null
    $env:TEMP = $env:TMP = $build
    $env:CL = $env:_CL_ = $env:LINK = $env:_LINK_ = $null
    $env:PATH = "$VcTools\bin\Hostx64\x64;$env:PATH"
    $env:INCLUDE = "$VcTools\include;$win\ucrt;$win\shared;$win\um;$win\winrt"
    $env:LIB = "$VcTools\lib\x64;$WindowsKit\Lib\$version\ucrt\x64;$WindowsKit\Lib\$version\um\x64"
    $env:NODE_DISABLE_COMPILE_CACHE = '1'
    $argsCl = @('/nologo','/EHsc','/std:c++20','/permissive-','/W4','/utf-8','/MD',
        '/DWIN32_LEAN_AND_MEAN','/DNOMINMAX','/D_WIN32_WINNT=0x0A00',
        '/DFC_MCP_OFFLINE','/I.','/Ihost','/Itests\support','/I..\src','/I..\core\include','/I..\strict\include','/I..\hotspot\include',
        "/I$Jmn\include\kit\saya_json\third_party\yyjson\src",
        '/Fo.build\','/Fe.build\mock_host.exe',
        'host\auth.cpp','host\pipe.cpp','host\pairing.cpp','host\service.cpp','host\wire.cpp','host\history_store.cpp',
        '..\src\desktop_mcp.cpp',
        'tests\mock_host.cpp','..\src\home_model.cpp','..\tests\catalog_seed.cpp','..\src\node_credentials.cpp',
        '/link','/INCREMENTAL:NO',"$Jmn\lib\saya_json_raw.lib",'bcrypt.lib','advapi32.lib','crypt32.lib')
    & cl.exe @argsCl
    if ($LASTEXITCODE) { throw 'MCP mock host build failed' }
    if (!$BuildOnly) {
        # Exercise the generated JSON and real --desktop CLI against a test-only pipe.
        $scripts = Join-Path $build 'mcp'
        New-Item -ItemType Directory -Force -Path $scripts | Out-Null
        foreach ($file in 'server.mjs','catalog.mjs','rpc.mjs','board-demo.mjs','demo.mjs') {
            Copy-Item -LiteralPath $file -Destination $scripts -Force
        }
        $pipe = [IO.File]::ReadAllText((Join-Path $root 'pipe.mjs'))
        if (!$pipe.Contains('FuckingClash.MCP.Pair.v1')) { throw 'Missing test pipe substitution' }
        [IO.File]::WriteAllText((Join-Path $scripts 'pipe.mjs'), $pipe.Replace('FuckingClash.MCP.Pair.v1','FuckingClash.MCP.Pair.v1.Test'))
        & node --test --test-reporter=spec tests/native.test.mjs tests/plan-native.test.mjs tests/history-native.test.mjs tests/desktop-native.test.mjs
        if ($LASTEXITCODE) { throw 'MCP pipe tests failed' }
    }
} finally {
    Pop-Location
    foreach ($key in $old.Keys) { [Environment]::SetEnvironmentVariable($key, $old[$key]) }
}
