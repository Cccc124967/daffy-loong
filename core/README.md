# mihomo 内核管理器

[Host](include/fc/core_host.h) 把一个 [Manager](include/fc/core_manager.h)、一把网络锁和一个[网络控制器](../strict/CONTROL.md)放在一起。接入时首页、设置和托盘应共用同一个 Host。构造、暂存和读取快照不会启动内核。[下载和安装服务](UPDATES.md)与运行宿主相互独立。

## 给前端的接口

**离线联调**链接 `fc::network_preview`，沿用 `fc::network::preview::make_controller()`。模拟环境默认有一个正在运行的本机代理。下面的操作只对模拟控制器生效。

```cpp
#include <fc/network_preview.h>

auto preview = fc::network::preview::make_controller();
auto accepted = preview->request_refresh();
// 在后续 UI 帧读取，多次读取不会产生网络操作。
auto view = preview->snapshot();
```

**真实宿主**通过 `host.network()` 提供相同的控制器。内核初始为停止。完整的 Windows 工厂 `fc::core::make_windows_host(Options)` 位于 `fc::core_windows`。[Windows 桌面工厂](../src/desktop_updates.cpp)把 TUN 服务客户端、原生热点服务和 WFP 适配器交给[桌面宿主](../src/desktop_core.cpp)。后台准备与手动启动都可创建宿主。热点和保护需用户明确开启，当前桌面限制两者互斥。下表描述后端接口。桌面会自动执行冲突预检和巡检，支持普通模式和 TUN 的独立预查与[报告明细](../ui/conflicts.jmn)，没有按报告编号确认风险的界面。

| 操作 | 入口 | 完成条件 |
| --- | --- | --- |
| 提交配置 | 受信任后台调用 `host.stage(settings)` | 本地校验普通配置，成功后更新 `staged`，失败保留上次版本。严格约束在启动前另验 |
| [代理冲突预查](CONFLICTS.md) | `request_diagnose(tun, protection)` | 不启用目标模式，检查暂存配置。独立读取 `host.snapshot().preflight` 和会话报告 `observed` |
| 启动 | `request_core(true)` | 正常运行时幂等。停机后按暂存配置启动。原来已阻断时代表明确请求重连 |
| 独立桌面热重载 | `request_reload_core()` | 仅接受暂存时指定的运行实例。预检、原地应用和回读通过后更新 `applied`，保留 PID、实例代号和密钥 |
| 重启 | `request_restart_core()` | 先预查候选配置，再停热点，保留 TUN 目标和保护意图。换新进程、控制密钥和实例代号。未运行时可直接启动 |
| 停止 | `request_core(false)` | 可取消启动、重启或热重载。等热点和 ICS 停止，再确认自有进程树退出和 TUN 消失。不会解除网络锁 |
| 切换 TUN | `request_tun(enabled)` | 使用当前生效的配置重建进程。普通模式开 TUN 可启动内核。网络锁已经阻断时，先显式启动内核 |
| 防泄漏 | `request_protection(enabled)` | 独立于 TUN。停机时开启只建立阻断。运行时切换配置。解除前须先停严格热点 |
| 代理热点 | `request_hotspot(enabled, settings)` | 需已核验的 TUN。核心实例被替换后，热点保持关闭 |

控制器的 `Error::none` 表示请求已受理。观察 `network().snapshot()` 的 `revision`、`pending`、`result`、`core_running`、`tun_known`、`lock` 和 `sharing()`。后台故障也可以改变快照。使用 `host.snapshot()` 读取单独的内核进度。

- `phase` 有 `stopped`、`starting`、`running`、`stopping`、`failed`、`cleanup_required` 六态。只有 `running` 表示就绪。退出应用前等显式停机成功。清理未确认时保留宿主，重试关闭。析构只能尽力回收。
- `staged` 和 `applied` 是暂存与生效版本。切换 TUN 或保护不顺带应用待提交的配置。启动失败不自动回退到直连，也不自动重试。
- `instance` 区分不同运行实例。可显示 `pid`、`version`、`delay_ms`、`exit_code`、`result.native_code` 和 `cleanup.forced`。中文提示用 `fc::core::describe(result.error)`。是否已防护以网络锁状态为准。
- `Settings`、`Launch`、原始 YAML、节点绑定和控制密钥只留在可信边界内。不要传给界面、写日志或加入崩溃报告。快照不带这些字段。

## 桌面热重载

仅适用于启用了 `independent_proxy` 的受管桌面内核，要求绑定正确的 `Settings.replace_instance`，关闭 TUN、局域网共享、热点和网络锁。涉及局域网共享或已开启 TUN 时，[桌面端](../src/desktop_core.cpp)改用 `request_restart_core()` 应用配置，进程和 TUN 实例可能更换。使用网络保护时，应用新配置前需先关闭保护。

1. 在串行工作线程上预查冲突，固定当前进程对应的镜像和 SHA-256。独立的 Windows Job 使用同一工作目录运行 [`-t -d <home> -f -`](https://github.com/MetaCubeX/mihomo/blob/Meta/main.go#L151-L188)。通过标准输入传递运行副本，丢弃原生输出，仅接受正常退出且返回零。超时只回收预检进程。实际预检可能读取缓存或获取缺失的资源。
2. 再次核对实例、暂存版本和冲突，在确认归属的回环连接上发送 [`PUT /configs?force=true`](https://github.com/MetaCubeX/mihomo/blob/Meta/hub/route/configs.go#L388-L435)。JSON 的 `payload` 与预检输入完全一致。只接受 HTTP 204，随后核对版本、配置关键字段和监听归属。不会重置成功热重载的进程代号。
3. 预检失败、未发送或明确拒绝时保留旧配置。重载后核验失败时，尝试原地重新应用内存里的上一份已验证运行副本并回读。已发送但响应超时可能造成迟到的写入，不能用并发请求覆盖。此时或回滚无法核验时，先确认自有进程退出，再由桌面用上一次提交的配置尝试恢复一次。
4. 桌面在核验完成后才提交文件。文件提交失败会重新预检并恢复上一次提交的配置，禁止把未保存的新配置再次作为回滚目标。用户停止优先，恢复失败会保留草稿并提示检查内核。

## 运行统计

Windows 宿主在自有内核就绪后启动独立采样线程。约每秒更新一次 `host.snapshot()`，读取快照本身不会触发网络请求。设置 `Options.collect_metrics = false` 可关闭采样。离开 `running` 状态即清空本代样本，停止或重启前等待线程退出。

- `working_set` 通过创建子进程时保留的句柄读取 [Windows 工作集](https://learn.microsoft.com/en-us/windows/win32/api/psapi/nf-psapi-getprocessmemoryinfo)，单位为字节。读取失败时为空，与控制接口的采样结果相互独立。
- `metrics` 来自 [GET /connections](https://github.com/MetaCubeX/mihomo/blob/Meta/hub/route/connections.go#L15-L27)。只发布[累计上传与下载字节数、当前连接数](https://github.com/MetaCubeX/mihomo/blob/Meta/tunnel/statistic/manager.go#L78-L89)和单调时间戳 `sampled_at`。连接列表为 `null` 或空数组时计零，连接明细不进入快照或日志。按同一 `instance` 的相邻有效样本求字节差与时间差，遇到计数器回退或新实例应重新建立基线。
- 单次统计请求预算取 `Options.request` 与 200 毫秒的较小值，响应正文上限 4 MiB。超时、超限、字段无效时 `metrics` 为空，后续采样会重试。统计结果不参与健康判定或网络锁续租。

## 宿主输入和运行边界

- `Options` 通过 `executable` 指定已安装的本地文件，或通过 `catalog` 接入[下载、安装与自动更新后台](UPDATES.md)。两种方式都需要已有的专用工作目录和独立控制端口。只接受固定磁盘上的 `mihomo.exe` 或带 `-`、`_`、`.` 后缀的版本文件。检查并固定路径组件，拒绝重解析点。安装方负责验证来源和目录权限。管理器不搜索或接管外部进程。
- `Settings` 包含 `mihomo::Profile` 和按节点 ID 匹配的 `strict::RuntimeNodes`。所有实际输出的节点和每一跳都要绑定服务器、端口和协议参数。严格模式还要提供独立授权的物理上行 LUID、首跳端点和可信的 HTTPS 探测地址，缺少即拒绝。协议及规则约束见[严格配置](../strict/README.md)。
- 进程通过 [Windows Job 与受限句柄继承](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-updateprocthreadattribute)创建。使用替换环境、独立工作目录和 [mihomo 的标准输入模式](https://github.com/MetaCubeX/mihomo/blob/Meta/main.go#L145-L169)。启动参数只含可执行文件、`-d` 目录、`-f -`。标准输出与错误输出指向 NUL。给进程短暂的自然退出时间，必要时只终止自己的 Job 并记录 `forced`。强制结束不保证内核能执行退出清理。
- 使用独立目录前先备好所需的地理数据。原生内核自身可写入缓存，[缺失或损坏的地理数据可能触发下载](https://github.com/MetaCubeX/mihomo/blob/Meta/component/geodata/init.go#L86-L178)。禁用自动更新无法阻止首次加载。运行中的策略组和 DNS 可按配置发起网络请求。桌面端仅在用户明确应用后启用[局域网 TCP 共享](../docs/lan-sharing.md)。受管混合端口使用具名监听，内核原生混合端口必须回读为 0。
- [控制接口](https://github.com/MetaCubeX/mihomo/blob/Meta/hub/route/server.go#L98-L136)只监听 IPv4 回环地址。每次启动使用新密钥。发送认证头前核对已建立 TCP 连接的反向端点和自有 PID，不跟随重定向，不读取系统代理。只允许版本、配置回读、连接统计和指定代理延迟四类 GET，以及上文的固定配置重载 PUT。
- 启动时限内核对进程存活、`/version` 与 [`/configs` 运行参数](https://github.com/MetaCubeX/mihomo/blob/Meta/hub/executor/executor.go#L122-L150)，包括混合端口、模式、LAN 和 TUN 字段。这些字段不能证明整份规则逐字一致。配置由可信宿主独占生成和控制。TUN 启动前排除既有网卡，启动后绑定新别名、GUID 和 LUID。严格 TUN 另核对默认路由或两条半网段路由、若干数值目标的择路，以及物理上行到各个首跳的可用源地址。路由是瞬时观测，无法穷举所有更具体的例外。
- 严格健康检查用 [`/proxies/{name}/delay`](https://github.com/MetaCubeX/mihomo/blob/Meta/hub/route/proxies.go#L98-L137) 探测 `FC-DNS` 选用的具体节点或线路。代理名按 UTF-8 转义，拒绝含百分号或歧义路径段的探测目标。无默认外网探测站。目标应接受 HTTPS HEAD 并返回 204。[正延迟](https://github.com/MetaCubeX/mihomo/blob/Meta/adapter/adapter.go#L156-L267) 表明该路径完成了请求，无法单独证明响应码为 204、所有规则出口或 UDP 均正常。
- 默认启动预算 4.5 秒、单次请求 1.2 秒、检查间隔 1.5 秒、停机预算 3 秒。网络锁默认租期 5 秒。系统同步 API 可能超出预算。过期和旧代号不能续租。故障时先撤销本代通行，再按顺序清理热点与子进程。解除保护时，普通配置须在只允许回环控制口的限时窗口内核验。底层移除过滤规则与回读不具备原子性，若移除操作本身跨过时限，返回后才可能恢复阻断。

## 离线构建

需要 CMake 3.28、C++20 和 yyjson。Windows 更新器还需要 zlib。可使用 JMN Public SDK 0.6.3 提供的原始 C 库，或指定 `YYJSON_INCLUDE_DIR`、`YYJSON_LIBRARY` 和系统 ZLIB。SDK 配套使用 [zlib 1.3.1 公共头文件及许可](third_party/zlib/LICENSE)。构建不下载依赖。

```powershell
cmake -S core -B build/core-offline -A x64 -DJMN_SDK_ROOT=C:/sdk/jmn/0.6.3
cmake --build build/core-offline --config Release --parallel 4
ctest --test-dir build/core-offline -C Release -R '^offline_core_' --output-on-failure
```

CTest 使用内存进程与防火墙、模拟热点、HTTP 字节流、合成端口表、代理配置、虚拟路由表、合成发布包及构建目录下的临时文件。Windows 的 `offline_core_precheck` 另运行本次构建的[无网络测试程序](tests/validation_fixture.cpp)，固定程序路径和构建时散列，验证标准输入、退出码、隔离及超时清理。原生组合目标 `core_windows_link` 仅作编译链接检查，不注册为测试。

[Windows 掌机验收记录](../docs/windows-acceptance.md)另行覆盖真实 mihomo 的单跳 IPv4、系统代理、临时 TUN 助手、双开及关闭重开。没有验证正式服务安装升级、网络锁、热点、IPv6 或 DNS 泄漏。
