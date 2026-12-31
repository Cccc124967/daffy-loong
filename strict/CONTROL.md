# 防泄漏、TUN 与代理热点联动

应用内只保留一个 [fc::network::Controller](include/fc/network_control.h)。首页、设置页和托盘都向它提交目标状态，读取同一份快照。控制器不会操作系统代理开关，也不从界面图标或上次保存的偏好推断网卡已经就绪。

Windows 桌面使用 `request_protection(true, 0, smart)`。内核运行时先调用 `prepare_protection`，为当前线路生成并验证临时配置，保留通过预检的映像和启动参数，失败时不安装规则。成功提交只表示进入队列，完成后还要检查 `lock.online()` 或 `lock.blocked()`。用户明确选择修复时才调用 `request_repair()`，不依赖候选 YAML，也不重新启动内核。详见[Windows 保护和离线恢复](../docs/windows-protection.md)。

使用内核管理器时，`request_diagnose(tun, protection)` 对暂存配置做只读预查。重启、切换 TUN 和解除保护会在拆除健康会话前核对目标配置。普通模式的确认编号、运行中告警与独立模拟数据接口见[代理冲突检测](../core/CONFLICTS.md)。下方的内存预览控制器未挂载真实检测器。

## 前端离线联调

链接 `fc::network_preview`，使用[内存预览工厂](include/fc/network_preview.h)。这个目标只包含模拟网卡、内存防火墙和测试代理。没有真实网络保护能力，界面应标明模拟。

```cpp
#include <fc/network_preview.h>

namespace net = fc::network;
auto inputs = std::make_shared<net::preview::Controls>();
auto controller = net::preview::make_controller(inputs);
auto accepted = controller->request_refresh();
```

构造不读系统状态。首次刷新完成前，`tun_known` 为假，网络锁状态为 `unchecked`。每次请求返回 `net::Error`。`none` 表示受理，`busy` 表示有冲突的操作进行中。事件循环定时读取 `controller->snapshot()`，按 `revision` 变化更新显示。等 `ready()` 为真后再看操作结果 `result`，用 `net::describe(result)` 获取中文提示。

| 用户动作 | 控制器调用 | 后台行为 |
| --- | --- | --- |
| 启动内核 | `request_core(true)` | 已正常运行时保持当前实例。阻断后由用户明确发起重连 |
| 独立桌面热重载 | `request_reload_core()` | 仅向已确认的自有独立实例发出请求。TUN、热点或防护生效时拒绝，不改变这些开关。流程见[内核管理器](../core/README.md#桌面热重载) |
| 重启并应用新配置 | `request_restart_core()` | 停止热点与共享，按原 TUN 和保护意图创建新实例，热点保持关闭 |
| 停止内核 | `request_core(false)` | 可取消启动、重启或热重载。先停热点和共享，再停自有进程并确认 TUN 消失，保留网络锁 |
| 开启防泄漏 | `request_protection(true)` | 无需 TUN。先建立阻断，再由运行宿主验证代理。有普通热点时先封住转发并停止热点，不自动重开 |
| 解除防泄漏 | `request_protection(false)` | TUN 的目标开关不变。受保护的热点仍在运行或清理时返回 `stop_hotspot_first`，须先停热点 |
| 开启 TUN | `request_tun(true)` | 等待运行宿主确认网卡，并按原防护状态处理。不会启动热点 |
| 开启热点 | `request_hotspot(true)` | 未开 TUN 返回 `tun_required`。可提示用户手动开启。确认成功后重新请求热点 |
| 自定义热点 | `request_hotspot(true, ap)` | `ap` 是 `fc::hotspot::AccessPoint`。省略时沿用系统设置。不要记录口令 |
| 单独关闭热点 | `request_hotspot(false)` | 可取消未完成的热点启动。保留 TUN 和防泄漏状态 |
| 关闭 TUN | `request_tun(false)` | 自动取消启动或停止热点，确认无线电和共享均关闭后再关闭 TUN。重复的关闭请求合并 |
| 刷新 | `request_refresh()` | 核实当前状态和残留的锁，不重连、不解锁 |

**显示实际状态**

- `core_running` 是可选值。首次刷新前或没有生命周期能力时为空。内存预览默认模拟本机代理已运行。真实宿主初始为停止，使用[内核快照](../core/README.md)区分正在启动、运行、故障和待清理。
- `tun_known && tun.has_value()` 表示宿主确认 TUN 已开启。状态未知时禁用热点启动。
- `protection` 是独立的防泄漏意图。必须另读 `lock.phase` 和 `lock.enforcement`。`online` 表示代理可用，`blocked` 表示网络锁正在阻断，`unconfirmed` 表示无法确认保护，不能标为已保护。不要用防泄漏开关代替代理状态。
- `sharing()` 会核对本次 TUN、热点和严格转发授权。设备列表、网关及错误位于 `hotspot.session`，另看 `hotspot.worker` 和 `hotspot.session.cleanup`。清理失败后保留控制器并重试原关闭请求，不要直接销毁内核。
- 预览可设置 `inputs->proxy_available`、`send_heartbeats`、`fail_tun_switch`，或通过 `inputs->hotspot` 模拟网卡丢失、共享占用和客户数变化。恢复可用信号不会自动解除先前的阻断。

## 关闭顺序与失败处理

1. 串行处理请求。关闭 TUN 可以接管进行中的热点启动或停止。此时拒绝新的热点启动。
2. 调用同一 [热点服务](../hotspot/include/fc/hotspot_service.h) 的 `request_stop()`。严格模式先撤回热点放行。后台等服务操作结束，核实工作线程正常、会话空闲、`stopped_confirmed` 为真、无遗留热点预留和转发许可。共享仍占用、状态读不到或停止失败均不发出关闭 TUN 的命令。
3. 再次核对 TUN 的 GUID、LUID 和运行实例代号。即使标识复用也不能把旧操作施加到新实例。原本开启防护时，切换前先收回旧路径的通行许可，切换后按新路径验证。原来已因故障阻断时，切换 TUN 继续保持阻断。
4. 由运行宿主执行变更，随后重新读取 TUN 状态。关闭 TUN 不解除防泄漏。重新开启 TUN 不擅自恢复热点。应用退出时如要关停内核，也应先等关闭请求完成，不能用析构代替停机确认。

## 真实运行宿主的边界

`fc::network_control` 需要注入同一个 [NetworkLock](include/fc/network_lock.h)、`Runtime` 和创建 [Service](../hotspot/include/fc/hotspot_service.h) 的工厂。工厂须把收到的 `TunGuard` 和 `ForwardGuard` 一并传入服务。单独的热点、配置及网络锁模块仍可用于底层实现。不要在控制器之外并行切换运行实例或操作解锁。

- `Runtime::tunnel()` 从线程安全的内核缓存读取，不能等待界面。已确认关闭时返回空值，无法核实时抛出异常。GUID 用无大括号的小写形式，LUID 和实例代号不能为零。网卡或所属内核被替换时必须更新实例代号。
- `Runtime::apply(Transition)` 先对比 `expected`，再执行目标状态，保留原系统代理设置。保护模式下使用同一把锁完成[严格配置、绑定和健康确认](README.md)。`keep_blocked` 为真时禁止重新放行。退出防护时先在原锁仍阻断的状态准备普通模式，只有控制器可在成功后解除网络锁。启动失败或回读不匹配都要报告失败。
- [内核宿主](../core/include/fc/core_host.h)负责组合管理器、控制器、热点和网络锁。控制器串行轮询实例，等待共享期间也执行健康检查。保护失效时先撤回许可，随后清理热点和内核。Windows 桌面端已连接 TUN、热点服务和 WFP。保护与热点暂时互斥。TUN 已完成独立实机验收，热点共享及下游设备的外网出口尚未实测。

离线测试的构建指令见[网络锁测试](README.md#离线构建与测试)和[热点测试](../hotspot/README.md#离线构建和测试)。
