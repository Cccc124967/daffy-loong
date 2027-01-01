# Windows 安装与卸载

## 给使用者

Windows 10 / 11 x64 使用单个 `daffy-loong-setup.exe`。手动安装或修复时，请先从托盘退出程序。双击安装包并允许管理员授权后，向导会为所有用户安装程序并创建开始菜单快捷方式。桌面快捷方式默认勾选，手动安装完成后启动程序默认不勾选。安装器支持简体中文和英文。

### 选择安装位置

- 首次安装默认使用 `%ProgramFiles%\daffy-loong`。在「选择目标位置」点击「浏览」，选择其他磁盘或父目录，例如选 `D:\Apps` 后会安装到 `D:\Apps\daffy-loong`。也可以手动输入路径。在「准备安装」页核对最终位置。
- 请使用支持 Windows 文件权限的本地固定磁盘（例如 NTFS），路径不超过 200 个字符，不经过目录链接。首次安装需要新建专用的 `daffy-loong` 文件夹。已有同名目录时，请另选父目录。
- 更新和修复沿用已登记的安装位置。要换盘，请先正常卸载，再重新安装并选择新位置。卸载保留个人数据，重装后请核对开机启动项和外部 MCP 配置。已发布的 v0.1.1 和 v0.1.2 安装器仍固定使用系统程序目录。
- 选盘只改变程序文件的位置。个人配置和下载的 mihomo 仍在 `%LOCALAPPDATA%\FuckingClash` 下。若启用文件日志，可在「设置 → 界面与操作 → 日志设置」单独选择日志目录。

0.1.0 用户需要手动升级一次。从 0.1.1 起可在「设置 → 窗口与维护 → 桌面程序」发起[应用内更新](desktop-updates.md)。从 v0.1.1 或 v0.1.2 发起更新时，仍需按旧版提示手动停止代理、TUN 和内核。两端均支持自动交接时，请保持程序运行，点击向导中的「安装」后旧程序会自行退出。完成页默认勾选启动新版。

安装时不会下载 mihomo、注册 TUN 服务、打开系统代理或创建开机启动项。程序沿用当前用户原有的配置，**启动程序后可能按已有设置请求恢复 TUN**。首次使用时可到「设置 → 窗口与维护 → mihomo 内核 → 内核管理」手动检查、下载并安装内核。TUN 服务仍在明确启用 TUN 时按需申请管理员授权。

可选的 MCP 功能使用安装目录下的 `mcp` 脚本，需要另装 Node.js 22 或更高版本。从便携版迁移后，原有 MCP 客户端配置中的路径可能仍指向旧目录，请从新版本的设置重新复制。开机启动项也按路径判断归属，迁移前可先在旧版中关闭。

### 修复和卸载

- 同一版本安装包可以修复缺失或损坏的程序文件。已安装更高版本时会拒绝覆盖。请勿在系统目录手动移动程序或直接删除安装文件。
- 卸载前在应用中解除网络保护、断开代理和 TUN，退出所有用户会话中的 daffy-loong，并关闭运行中的 MCP 客户端。从 Windows「设置 → 应用」选择 daffy-loong 卸载。
- 确认卸载后，卸载器先核对修复工具、TUN 辅助程序和运行库，再通过只读检查确认没有遗留网络锁。检查失败会停止卸载。**卸载器不会自行解锁**。解除保护请参阅[Windows 网络保护与修复](windows-protection.md)。组件缺失时先用同版本安装包修复。
- 卸载器调用配套辅助程序移除经身份核对的机器级 TUN 服务及受管服务副本，影响本机所有用户。服务忙、身份不符或移除失败时会保留安装文件。它只移除卸载进程所在用户的启动项中精确指向本安装的命令，保留其他程序和 Windows 的启动批准设置。使用其他管理员账户提权时，原用户的启动项可能需要单独处理。
- 程序、配套文件、安装快捷方式和卸载登记随卸载移除。不会递归清空安装目录，也不会删除 `%LOCALAPPDATA%\FuckingClash` 内的订阅、配置、历史、日志和用户下载的 mihomo。其他客户端的配置保持原样。

## 构建与验证

使用 [Inno Setup 7](https://jrsoftware.org/inno-setup/downloads)、PowerShell 7 和 Windows x64 Release 构建。已验证编译器 7.1.1 x64。仓库中的构建脚本不下载编译器。可指定 `-CompilerPath`，也可设置 `DAFFY_ISCC` 或将 ISCC 放入 PATH。安装编译器时保留简体中文翻译。

```powershell
cmake -S . -B build/release-x64 -A x64 -DJMN_SDK_ROOT=C:/sdk/jmn/0.6.3 -DDAFFY_TEST_WATCHDOG=OFF -DDAFFY_WIN_ACCEPTANCE=OFF -DFC_RELEASE_REPOSITORY=Cccc124967/daffy-loong
cmake --build build/release-x64 --config Release --target daffy-loong
pwsh -File tests/windows_payload.ps1
pwsh -File tests/windows_installer.ps1 -ReleaseDir build/release-x64/Release
pwsh -File tools/BuildWindowsInstaller.ps1 -ReleaseDir build/release-x64/Release -CheckOnly
pwsh -File tools/BuildWindowsInstaller.ps1 -ReleaseDir build/release-x64/Release
```

**成品只写入项目根目录的 `release/<版本>/`。** 安装包固定为 `daffy-loong-setup.exe`。如需便携包，运行 `pwsh -File tools/PackageWindows.ps1 -ReleaseDir build/release-x64/Release`，同目录生成 `daffy-loong-windows-x64.zip`，附带离线预览时文件名为 `daffy-loong-windows-x64-preview.zip`。版本来自 CMake 缓存，修改版本后须重新配置和构建。

`-ReleaseDir` 指向已编译的输入目录。预检和打包中间文件留在 `build/`。同名成品已存在时停止并保留原文件。`-OutputDir` 和 `-OutputPath` 仅兼容与固定目标一致的旧命令。默认从 Visual Studio 查找 x64 CRT，也可传 `-RedistDir`。脚本输出 SHA-256，不会安装、上传或发布，也不替发布者签名。签名后要重新核对最终文件的哈希值。

请使用独立解包的 JMN Public SDK 和全新的构建目录。Windows 桌面配置时会检查 SDK 编译器与运行库的发行类型、版本、平台及清单文件哈希。安装包和便携包脚本都会检查清单是否与配置时一致，拒绝旧的外部文件监听源码配置，并核对主程序版本和发布仓库。正式安装包的大小上限为 128 MiB，签名后也要检查最终大小。

[共享清单](../tools/WindowsPayload.ps1)仅列入四个程序、四个桌面运行库和六个 MCP 模块。不会打包测试程序、配置文件、内核、开发工具或整个 Release 文件夹。TUN 服务独立静态链接 MSVC 运行库，以便在 ProgramData 的服务目录中独立运行。固定的安装标识为 `daffy-loong.windows.x64`。

[安装脚本](../installer/windows/daffy-loong.iss)在代码中检查当前会话的单实例互斥体。手动安装和卸载要求程序已退出。应用内更新通过一次性事件请求退出，最多等待 60 秒，不强制关闭进程。卸载预检在用户确认后的 `usUninstall` 执行，失败时按 [Inno Setup 的 Abort 事件规则](https://jrsoftware.org/ishelp/topic_isxfunc_abort.htm)中止删除。

[清单测试](../tests/windows_payload.ps1)检查成品路径、同名文件保护、白名单、构建开关、平台、文件格式、缺失或空模块和重解析点。[生命周期测试](../tests/windows_installer.ps1)单独编译低权限测试安装器，在 build 下使用占位文件和模拟的服务、保护结果。它不登记系统卸载项，不创建快捷方式，不执行产品程序，不改写开机启动项。测试覆盖安装目录、版本回退保护、运行中拦截、安装、更新交接、过期请求、修复、异常中止、卸载和外来文件保留。

## 发布前的实机检查

1. 在未预装 VC++ 运行库的干净 Windows x64 测试机上选用非系统盘，核对管理员提示、显示缩放、开始菜单、桌面快捷方式、应用列表中的版本和卸载项。检查安装后未自动启动，普通用户能启动程序但不能改写程序文件。检查后续修复、更新沿用所选位置，卸载后可以重新选盘。
2. 在未配置 mihomo 的环境确认内核入口可用、MCP 默认关闭。检查同版本修复不会覆盖个人数据。
3. 使用有本地控制台和恢复手段的隔离设备验证保护锁、TUN 服务占用、正常卸载和重新安装。真实网络测试需要单独授权。
4. 用两个不同的正式版本验证[整包更新](desktop-updates.md)。分别取消管理员授权、在点击「安装」前关闭向导，确认旧程序继续运行。完成覆盖安装后核对程序与卸载项版本、配套文件、启动用户、快捷方式和个人数据。
