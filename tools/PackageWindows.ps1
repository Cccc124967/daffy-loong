#requires -Version 7.0
# Package an existing Windows Release build. No build, downloads or application launch.
# pwsh -File tools/PackageWindows.ps1 -IncludePreview -OutputPath build/daffy-loong-x64.zip
using namespace System.IO
using namespace System.IO.Compression

[CmdletBinding()]
param(
    [string] $ReleaseDir = "$PSScriptRoot/../build/daffy-background/Release",
    # Directory that contains the four DLLs, e.g. .../x64/Microsoft.VC145.CRT
    [string] $RedistDir,
    [string] $OutputPath,
    [switch] $IncludePreview
)

$ErrorActionPreference = 'Stop'
$buildRoot = [Path]::GetFullPath("$PSScriptRoot/../build")
$runId = [Guid]::NewGuid().ToString('N')
$stageDir = Join-Path $buildRoot "package-windows-$runId"
if (!$OutputPath) {
    $OutputPath = Join-Path $buildRoot "daffy-loong-windows-x64-$runId.zip"
}
$OutputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
if ([Path]::GetExtension($OutputPath) -ne '.zip' -or (Test-Path -LiteralPath $OutputPath)) {
    throw "Choose an unused .zip output path. Existing files are preserved. $OutputPath"
}

. "$PSScriptRoot/WindowsPayload.ps1"
$payload = Get-DaffyWindowsPayload -ReleaseDir $ReleaseDir -RedistDir $RedistDir -RequireCache
Assert-DaffyDesktopVersion $payload
Assert-DaffyPublicSdk $payload
$files = $payload.Files

$readme = @'
daffy-loong · Windows x64

请完整解压到新文件夹，随后双击 daffy-loong.exe。此版本未开启两分钟自动退出的测试看门狗。
程序会沿用这台电脑上当前 Windows 用户已保存的设置。压缩包不含个人配置、订阅或 mihomo 内核。

在「设置 → 界面与操作 → daffy-loong」开启彩蛋。动态背景跟随已确认的「系统代理」状态。
视频就绪后，侧栏和卡片变为半透明玻璃，卡片自带的风景、地标和星光会收起。关闭彩蛋即可恢复原样。
单独切换虚拟网卡（TUN）不会触发变身。系统代理和 TUN 开关都会实际更改 Windows 网络设置。

内置方案使用首页选中的线路。请先导入订阅或手动添加节点并选好线路，再保存和应用方案。
更新订阅时会提示跳过的条目数。旧缓存中无法转换的链接不会列入候选，请更新订阅或更换来源。
局域网共享仅在本次启动后明确应用方案时生效。请核对绑定地址、允许和拒绝网段后选择「应用并共享」。
共享使用原混合端口，仅支持 HTTP 和 SOCKS5 的 TCP 连接。关闭共享后也要应用。系统代理开关不控制共享。
IP 页只显示网络保护状态，不能据此判断是否存在流量泄漏。局域网通知的「测试」只发送通知。

若本机尚未安装内核，请联网进入「设置 → 窗口与维护 → mihomo 内核 → 内核管理」，
依次点击「检查更新」「下载」「安装」。安装完成后可返回首页操作。
TUN 使用配套的 daffy-loong-tun-service.exe，请一起解压。首次安装、旧服务迁移和内核副本变化时可能出现管理员授权提示。
内核升级或回退不打断当前会话。新会话再次开启 TUN 时才按需同步服务副本。服务忙时请先结束原会话。
本版 TUN 服务已静态链接所需的 C++ 运行库。
'@
if ($IncludePreview) {
    $files['Astra-preview.html'] = Join-Path $buildRoot 'astra_demo/index.html'
    $readme += "`r`n`r`n只想看动画时，用浏览器打开 Astra-preview.html 即可离线预览。预览不会更改系统代理。"
}

$readme += "`r`n`r`n可选功能 MCP 默认关闭。需要时让本地 AI 客户端使用 Node.js 启动 mcp/server.mjs，在设置中复制配置并逐次授权。请保留 mcp 文件夹。"
$null = New-Item -ItemType Directory -Path $stageDir
$null = New-Item -ItemType Directory -Path (Join-Path $stageDir 'mcp')
$hashes = [System.Collections.Generic.Dictionary[string,string]]::new([StringComparer]::Ordinal)
foreach ($name in $files.Keys) {
    $hashes.Add($name, (Get-FileHash -LiteralPath $files[$name] -Algorithm SHA256).Hash)
    Copy-Item -LiteralPath $files[$name] -Destination (Join-Path $stageDir $name)
}
$readmePath = Join-Path $stageDir '说明.txt'
[File]::WriteAllText($readmePath, ($readme -replace '\r?\n', "`r`n") + "`r`n", [Text.UTF8Encoding]::new($true))
$hashes.Add('说明.txt', (Get-FileHash -LiteralPath $readmePath -Algorithm SHA256).Hash)

$null = [Directory]::CreateDirectory([Path]::GetDirectoryName($OutputPath))
[ZipFile]::CreateFromDirectory($stageDir, $OutputPath, [CompressionLevel]::Optimal, $false, [Text.Encoding]::UTF8)
$archive = [ZipFile]::OpenRead($OutputPath)
try {
    foreach ($entry in $archive.Entries) {
        $name = $entry.FullName
        if (!$hashes.ContainsKey($name)) { throw "Unexpected or duplicate entry. $name" }
        $stream = $entry.Open()
        try { $actual = (Get-FileHash -InputStream $stream -Algorithm SHA256).Hash }
        finally { $stream.Dispose() }
        if ($actual -ne $hashes[$name]) { throw "ZIP checksum mismatch. $name" }
        $null = $hashes.Remove($name)
    }
    if ($hashes.Count) { throw "Missing entries. $($hashes.Keys -join ', ')" }
} finally { $archive.Dispose() }

[pscustomobject]@{
    Zip = $OutputPath
    SHA256 = (Get-FileHash -LiteralPath $OutputPath -Algorithm SHA256).Hash
    VerifiedEntries = $files.Count + 1
    Staging = $stageDir
    Redist = $payload.RedistDir
}
