# mihomo 下载、安装与自动更新

[Updater](include/fc/core_update.h) 管理安装目录。[Host](include/fc/core_host.h) 管理正在运行的进程。两个后台使用独立工作线程。更新器没有启动、停止内核或改变系统网络设置的接口。下载和校验不会占用防泄漏心跳线程。

## 接入方式

桌面通过 `fc::core_download` 接入下载服务。由[应用生命周期](../src/main.cpp)创建和释放[更新服务](../src/desktop_updates.cpp)，[界面适配](../src/core_updates.cpp)把更新器快照转换成[内核管理弹窗](../ui/core_updates.jmn)和版本显示需要的字段。专用安装目录为 `%LOCALAPPDATA%\FuckingClash\mihomo`，与配置和其他客户端分开。运行版本与内存、流量指标由[运行宿主](README.md#运行统计)单独报告。

普通启动只执行本地检查。启用自动更新后，启动时的自动任务先核验本地安装，已有安装才会查询正式版。旧版仅保存偏好的开关需要重新开启。手动安装只提交本次已下载并校验的包，程序退出会丢弃未安装的包。安装或回退前若当前版本或上一个版本发生变化，本次操作会中止，重新检查后再决定。确认回退先持久化关闭自动更新，关闭失败时不回退。

下面的示例展示如何把已安装版本目录交给运行宿主。

```cpp
namespace core = fc::core;
namespace update = fc::core::update;

update::Options package;
package.directory = trusted_versions_directory;
auto updater = update::make_windows_updater(package);
core::Options runtime;
runtime.catalog = updater;
runtime.home = trusted_runtime_directory;
runtime.controller_port = local_control_port;
runtime.probe_url = approved_probe_url;
auto host = core::make_windows_host(runtime);
```

- `directory` 使用受信任的本地绝对路径。选择应用专用的空目录，或指定已有可信父目录下尚未创建的子目录。首次安装会创建最后一级。不要和运行目录、下载目录、用户配置目录共用。安装宿主负责目录权限，特别是准备以提升权限运行内核时。
- `runtime.catalog` 和 `runtime.executable` 二选一。固定路径模式保持原行为。托管模式下，每次打开应用先调用一次 `request_inspect()`，等本机清单验证完成后再显示可用版本。没有选中版本时启动会失败，不会搜索 PATH 或调用外部进程查询版本。
- 前端只读取 `snapshot()`。操作返回 `Status::ok()` 表示已受理，检查 `revision` 的变化，再根据 `ready()`、`last` 和 `result` 显示完成情况。中文提示由 `update::describe(result.error)` 提供。不要在界面线程等待工作线程。离线联调可用 `fc::core_update` 注入内存 `Source`，参见[模拟发布源和临时目录测试](tests/updater.cpp)。

| 用户动作 | 更新器调用 | 行为 |
| --- | --- | --- |
| 读取安装记录 | `request_inspect()` | 验证清单、本地镜像和上一个版本。没有网络请求 |
| 检查更新 | `request_check()` | 查询正式版和当前架构对应的资产。只更新可用版本信息 |
| 单独下载 | `request_download()` | 下载并核验新版本，解压后的镜像只保留一份在内存中，关闭应用后释放 |
| 安装或一键更新 | `request_install()` | 优先使用本次已验证的包，无缓存则获取最新正式版并安装。已有同一版本时无需重复下载 |
| 开启自动更新 | `set_auto_update(true)` | 已安装时立即检查，之后每 24 小时检查并安装新版。首次安装需单独发起 |
| 更改周期 | `set_auto_update(true, interval, false)` | 周期可设为 1 小时至 30 天，第三个参数为假时先等待一个周期 |
| 关闭自动更新 | `set_auto_update(false)` | 停止调度，取消尚未提交的自动任务，保留手动任务 |
| 取消 | `cancel()` | 下载和核验阶段可取消。提交和回退进入不可打断阶段后返回 `busy` |
| 回退 | `request_rollback()` | 重新校验后交换当前与上一个版本，暂停本次会话的自动更新。无需联网 |

自动更新默认关闭，只在宿主运行期间调度。没有计划任务、系统服务或开机自启项。遇到失败保留已安装的可用版本，等下一周期或用户手动重试。不会为了下载另开防火墙例外或解除网络锁。

## 进度和版本切换

- `phase` 为 `inspecting`、`checking`、`downloading`、`verifying`、`installing`、`rolling_back` 或 `idle`。下载进度为 `received / total`，仅在总量有效时显示。后续检查时间为 `next_check`。
- `latest` 和 `asset` 是上次成功检查得到的版本与包名。`available` 表示发现更新。`downloaded` 是已校验且尚未安装的内存版本。`inventory.current` 和 `inventory.previous` 是清单选中的版本和可回退版本。
- `host->snapshot().managed_version` 表示进程选用的版本。运行时与 `inventory.current->version` 不同时显示「重启后生效」。安装、自动更新和回退都不会自行切换运行实例。切换 TUN 或防泄漏也不会顺带切换版本。
- 启用 TUN 时，[管理器](src/manager.cpp)先校验并固定本次选中的目录映像，再向进程后端查询实际运行路径。服务使用独立副本时，管理器用同一份 SHA-256 校验并固定副本。预检、智能和严格保护、解除保护时的临时控制通道及进程启动共用该路径。没有受管摘要的固定路径模式不允许切换到其他映像。关闭 TUN 后仍沿用本次会话的原目录版本。
- [离线测试](tests/manager.cpp)模拟服务副本缺失、路径异常、摘要不匹配、切换保护、升级和回退。该测试使用内存防火墙及模拟进程，不能代替 Windows 常驻服务和系统过滤规则的实机验收。
- 确认切换时走 `host->network().request_restart_core()`。若已停机，用 `request_core(true)`。已有会话重启前先校验并锁定候选文件，失败时保留原会话和热点。通过预检后，按[网络控制器](../strict/CONTROL.md)顺序停热点、撤回旧授权、停止旧进程，再使用新镜像的绝对路径建立授权。进程创建前再次核验固定句柄，启动后核对实际版本。切换中若新进程启动失败，严格模式保持阻断，须显式回退或重新启动。

## 发布源与完整性

1. 只使用 [MetaCubeX/mihomo 正式发布](https://github.com/MetaCubeX/mihomo/releases/latest)和 [GitHub Releases API](https://docs.github.com/en/rest/releases/releases#get-the-latest-release)。拒绝草稿、预发布、非标准版本、重复匹配和低版本覆盖。按数字比较三个版本段。Windows x64 选 `amd64-v1`，缺少时兼容旧名 `amd64-compatible`。ARM64 选 `arm64`。以[官方打包脚本](https://github.com/MetaCubeX/mihomo/blob/Meta/.github/workflows/build.yml#L61-L69)为准，普通 `amd64` 可能需要更高指令集。
2. [WinHTTP 实现](src/windows_download.cpp)使用 HTTPS。API 地址和下载路径由代码限定，元数据不接受跳转。下载只接受有限次数的 GitHub 发布资产域名跳转，禁用自动认证和 Cookie。遵循当前用户的代理配置。仅使用选定的 HTTP 代理或系统指定的直连路径，代理失败不另试直连。认证代理、SOCKS、无法解析的 PAC 或仅启用 WPAD 却未发现代理的环境可能无法下载。默认元数据超时 15 秒，文件超时 180 秒。
3. 按[发布资产字段](https://docs.github.com/en/rest/releases/assets#get-a-release-asset)核对完整文件大小和 SHA‑256。缺失摘要则拒绝安装。ZIP 上限 64 MiB，解压上限 128 MiB。只接受与[官方内部文件名](https://github.com/MetaCubeX/mihomo/blob/Meta/.github/workflows/build.yml#L222-L225)完全一致的单文件，校验 CRC、PE32+、架构、节区和入口边界。解压过程不运行任何程序。摘要与文件都来自 GitHub，校验不能替代独立的发布者签名。
4. 二进制文件以版本号和内容摘要命名。同目录临时写入、刷新、回读，最后原子替换 `fc-mihomo.manifest`。并发安装会比较提交前的清单。遇到名称冲突、重解析点、硬链接、篡改或无法验证的文件会停止。旧镜像暂不自动清理，以免误删仍在使用的版本。清单只记录两个版本。首次安装若异常断电留下无有效清单的非空目录，更新器会保留现场并拒绝接管。

## 离线验证

从项目根目录构建[桌面更新联调测试](../tests/core_updates.cpp)。测试仅链接本地更新逻辑并注入内存发布源，覆盖进度、取消、自动升级、重启重读、回退和并发变更。偏好迁移由 `LogsTests` 验证。

```powershell
cmake -S . -B build/core-desktop -A x64
cmake --build build/core-desktop --config Release --target CoreUpdatesTests LogsTests
ctest --test-dir build/core-desktop -C Release -R '^offline_desktop_core_updates$' --output-on-failure
.\build\core-desktop\tests\Release\LogsTests.exe
```

使用[内核离线构建命令](README.md#离线构建)。`offline_core_update_url`、`offline_core_update_archive`、`offline_core_update_store`、`offline_core_updater` 验证下载地址、模拟压缩包、文件事务和调度。`offline_core_manager` 使用模拟进程验证切换时序。测试只在构建目录中创建临时假文件，使用无程序逻辑的合成 PE 头和空节，不加载文件。下载适配器和真实启动器只参与编译与链接检查。
