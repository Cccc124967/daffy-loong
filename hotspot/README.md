# 代理热点后端

Windows 桌面程序在用户打开「代理热点」时向受管内核的网络控制器提交共享请求。上游限定为当前 TUN，手机无需手动设置 HTTP 代理。IPv4 流量按 mihomo 规则分流。未实测 Windows 对该 TUN 的实际共享能力、手机出口或异常退出后的系统恢复。macOS 目前没有此后端。

## 给前端的离线接口

需要联动 TUN、防泄漏和热点时，使用[统一网络控制器](../strict/CONTROL.md)和 `fc::network_preview`。下面的单热点接口适用于独立调试或控制器内部。不要同时创建两个服务来操作同一热点。

桌面预览只需链接 `fc::hotspot_preview`。它只使用内存中的虚构设备和连接，无法操作 Windows 热点。两个后端都通过 [Service](include/fc/hotspot_service.h) 交互。把服务和控件保存在应用层，切换页面时保留实例。

```cmake
target_link_libraries(FuckingClash PRIVATE fc::hotspot_preview)
```

```cpp
#include <fc/hotspot_preview.h>

namespace hs = fc::hotspot;
auto controls = std::make_shared<hs::preview::Controls>();
auto service = hs::preview::make_service(controls);

// 各操作对应不同的界面事件，上一项结束后再发下一项。
auto queued = service->request_discovery();
auto state = service->snapshot();
```

| 事件 | 调用及判断 |
| --- | --- |
| 打开页面 | `request_discovery()` 取默认共享能力。也可传具体 TUN GUID。检查 `discovery->radio` 和 `discovery->network` 各自的状态 |
| 启动预览 | `service->request_start({hs::preview::tunnel, std::nullopt})`。自定义配置时把第二项换成 `hs::AccessPoint{"FC Demo", "example-only", hs::Band::automatic}` |
| 刷新 | `snapshot()` 只读内存。按 `revision` 变化刷新。`pending` 描述正在处理的操作，`session.active()` 表示已核对共享关系 |
| 查看设备 | `session.gateway` 来自下游网卡。`client_count` 与 `max_clients` 为当前数和上限。仅当 `clients_available` 时显示 `clients` 中的 MAC 和地址，列表不可用时不要推断无人连接 |
| 模拟变化 | `controls->clients = 1`、`controls->tunnel_ready = false` 模拟设备离开和上游丢失。启动前可设 `controls->sharing_busy = true` 或 `controls->capability = hs::Capability::hardware` |
| 停止或取消 | `request_stop()` 可在启动过程中调用。等待 `pending == hs::Operation::none`，检查 `session.phase` 和 `session.cleanup`。退出前也应主动停止并检查清理结果 |

请求返回成功仅表示已入队。若 `worker` 失败，显示后台初始化错误。若 `session.status` 失败，显示操作或掉线原因。若 `session.cleanup` 失败，单独提示用户核对系统设置。用 `hs::describe(status.error)` 取中文提示，`native_code` 保留系统数值错误码。清理未完成时可能仍有热点或未恢复的配置，不能显示“已安全关闭”。

`cleanup_required` 状态禁止再次启动，可重试 `request_stop()`。超时会在后台继续核对。归属丢失或设置被用户改过时，服务放弃控制并报告冲突，不强制停止他人的热点或覆盖新密码。析构会等待工作线程，仅作尽力清理，UI 退出时应预留时间。

尝试启动后，`session.stopped_confirmed` 只有在原上游热点已关闭且完整 ICS 快照确认共享清空时才恢复为真。启动或停止操作进行中可能仍显示上一份报告。关闭 TUN 前必须同时检查工作线程正常、无待处理操作、会话已回到 `idle`、停机已确认，以及严格网络锁没有留下热点许可和预留。联动控制器统一执行这些检查。

## Windows 后端

[Windows 适配器](src/windows_platform.cpp) 使用独立 MTA 工作线程。目标名为 `fc::hotspot_windows`。仅编译或链接不会开热点。不要在预览页面创建真实后端。[内核宿主](../core/README.md)通过 `make_windows_service(TunGuard, ForwardGuard)` 绑定本次隧道与转发授权。启动必须由用户明确触发。

1. 调用方从当前内核实例取得 TUN 的 GUID，用线程安全的 `TunGuard` 校验该实例仍存活、仍持有此 GUID 且允许共享。内核重启或切换 TUN 后旧会话必须返回 false。不要以网卡名称、当前默认网卡或 UI 开关代替凭据。回调不应阻塞、调用 UI 或反向等待热点服务。
2. 探测时分别检查 [Windows 热点能力](https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.tetheringcapability?view=winrt-28000)、网卡和现有 Internet 连接共享（ICS）。物理网卡、Wi-Fi 上行、未知归属的隧道、已有共享和非关闭状态的热点均不能启动。普通上网连接可开热点不代表指定 TUN 同样可共享。系统权限或驱动限制也可能阻止启动。
3. [WinRT 以明确的连接配置作为共享上游](https://learn.microsoft.com/en-us/uwp/api/windows.networking.networkoperators.networkoperatortetheringmanager.createfromconnectionprofile?view=winrt-26100)。找不到对应的活动连接配置或者系统拒绝时，停止操作。不会先共享物理网络再切换，也不直接调用会[取代已有公网共享](https://learn.microsoft.com/en-us/windows/win32/api/netcon/nf-netcon-inetsharingconfiguration-enablesharing)的 ICS 写接口。
4. 省略 `access_point` 时沿用 Windows 现有设置。自定义时先备份原值，再临时修改并回读验证。SSID 限有效 UTF-8 的 1 至 32 字节，密码限 8 至 63 个可打印 ASCII 字符，两者首尾均不能是空格。系统还会检查频段支持。Windows 10 的配置更改可能持久化，正常停止或失败时仅在配置仍匹配本次写入值的情况下尝试恢复。服务不把密码写入日志、状态快照或本项目的 INI 文件。不要记录请求、设备地址或完整的网络快照。
5. [会话控制器](src/session.cpp) 在系统报告启动成功后验证唯一的 ICS 公网侧为指定 TUN，唯一的私网侧为可用的虚拟 Wi-Fi 接口，且已分配有效 IPv4。允许接口短暂延迟就绪，明确发现错误上游则立即进入撤销流程。运行时约每秒复查一次，丢失上游、权限或共享关系时尝试停掉本会话并恢复设置。
6. 执行系统操作可能需要时间。只读 WinRT 异步请求等待 5 秒，写入和启停等待 30 秒。操作超时后保留未决任务，系统确认结果前不会将它当作成功或重新启动。系统调用本身和退出清理不承诺固定总耗时。

## 严格防泄漏联动

下述组合用于独立后端集成。当前 Windows 桌面要求先关闭保护才能启动代理热点，也要求先停止热点才能开启保护。

开启[严格网络锁](../strict/README.md)后，热点服务还需要一个 [ForwardGuard](include/fc/hotspot.h)。链接 `fc::strict_hotspot`，使用 `fc::strict::make_hotspot_guard(lock, online.generation)` 为本次在线会话创建一个实例。将它作为第二个参数传给 `make_windows_service(tun_guard, forward)`，离线模拟用 `preview::make_service(controls, forward)`。原有 `TunGuard` 仍要核验归属。旧接口未传防护对象时没有严格热点能力，不能据此点亮防护标识。

1. 先确认当前会话在线且绑定 TUN。在任何配置写入或开启热点前预留网络锁。预留阶段仍禁止转发，拒绝预留时不启动无线电。
2. 仅当 ICS 上游和下游唯一、LUID 与索引都匹配且私网地址及前缀有效，才允许热点与 TUN 双向转发 IPv4。只在私有接口开放受限的 DHCP 和 DNS。热点 IPv6 转发和物理网卡转发始终阻断。
3. 每次轮询重新核实同一路径。需同时满足 `session.active()`、本次网络锁 `online()` 和 `hotspot_allowed` 才可显示严格热点在线。若收到 `forwarding_denied`，不得回退到不带防护对象的服务。
4. 先撤销转发，再停热点。确认无线电关闭且 ICS 清空才解除预留。停止过程中或无法确认清理时，`hotspot_reserved` 保持为真，网络锁不允许解锁或重新接入。先重试 `request_stop()`。进程重启后应核实遗留热点和共享均已停止再考虑解锁。

**验证边界**　拓扑正确仅说明 Windows 声明的共享上下游正确。未在真实设备验证热点发射、客户端上网、DNS、IPv6、UDP、出口 IP 或头显串流。普通模式的 `DIRECT` 规则依然可能直连。严格模式在离线模拟中验证了授权范围和故障处理。热点没有按设备独立选路或崩溃后的自动恢复。手机自行切换蜂窝网络、其他 Wi-Fi 或同一热点内的二层通信不受宿主出口策略控制。

## 离线构建和测试

在仓库根目录运行。独立模块不依赖 JMN。Windows 适配器使用 C++20、MSVC 和含 C++/WinRT 的 Windows SDK，当前编译环境为 10.0.26100.0。

```powershell
cmake -S hotspot -B build/hotspot-offline -A x64
cmake --build build/hotspot-offline --config Release --parallel 4
ctest --test-dir build/hotspot-offline -C Release --output-on-failure
```

CTest 仅注册 `offline_session` 和 `offline_service`。两者均不链接 Windows 适配器。[链接检查](tests/link_only.cpp)只验证原生符号能解析，不注册为测试。主工程的 Windows 桌面目标通过 `fc::core_windows` 链接 `fc_hotspot_windows`，通过 `fc::network_preview` 链接内存预览组件。启动时[注入真实控制器](../src/main.cpp)，[热点工厂](../src/desktop_updates.cpp)选择 Windows 后端。测试通过不能证明网卡支持共享或设备能够联网。
