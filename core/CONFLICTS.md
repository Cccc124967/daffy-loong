# 代理冲突检测

[内核管理器](README.md)在启动前、启动就绪前和运行期间检查可能争用的资源。显式停机后再看本地端口和系统代理是否还指向已经停止的服务。单独发起检测不会开启内核、TUN、防泄漏或热点。检测结果只反映采样时刻。

## 前端接入

桌面端在[冲突检测窗口](../ui/conflicts.jmn)中读取已发布的[报告明细](../src/conflict_view.h)。打开窗口只读快照。两种手动预查分别调用 `request_diagnose(false, false)` 和 `request_diagnose(true, false)`，使用当前宿主的暂存版本。工作线程忙、正在提交配置或等待清理时不能提交预查。下文提到的确认接口仅供支持风险授权的宿主使用，桌面没有放行按钮。

手动预查在复用已核验监听时也会读取系统代理，便于排查启动后其他客户端造成的变化。自动巡检和复用同一监听的操作可能跳过该项，以报告的 `target.inspect_proxy` 为准。两份报告的范围和结论可能不同。预查发现新风险不会自动中断运行中的服务。

在受信任宿主完成 `host.stage(settings)` 后，使用同一个 `host.network()` 控制器。构造、暂存和读快照不采集系统信息。

```cpp
auto& control = host.network();
auto accepted = control.request_diagnose(want_tun, want_protection);
// 在后续帧等 control.snapshot().ready()，并核对网络操作结果。
auto state = host.snapshot();
if (state.preflight) {
    const auto& check = *state.preflight;
    for (const auto& finding : check.report.findings) {
        auto text = fc::core::conflict::describe(finding.issue);
        // 展示 text、level 及可选的本地端点、PID 和进程名。
    }
}
```

- `request_diagnose` 只预查暂存配置和指定的目标模式。返回 `none` 表示请求被受理，完成时网络结果为 `none` 表示生成了报告。未暂存配置、模拟控制器未实现检测时，完成结果为 `invalid_request`。预查成功不能代替启动时的配置、文件和健康校验。
- `preflight` 记录最近一次操作前检查或手动预查，含报告编号 `id`、目标 `target`、配置版本 `settings_revision`、采样时间 `sampled` 和手动预查标志 `diagnostic`。启动与重启用暂存版本，切换 TUN 或防泄漏用当前生效版本。启动成功后清除预查报告。桌面只在得到新的手动报告、版本和模式匹配且请求成功时更新完成提示。过期报告隐藏端口建议。手动预查不会改写原操作的错误码。
- `observed` 是当前或最近一次实际会话的检测报告。`observed_context` 保存采样时的目标、配置版本、实例和时间。只有运行中且实例和生效版本都匹配时才标为运行巡检。完整巡检成功后即使结果未变也会更新采样时间。故障清理保留失败现场。显式从运行状态停机后显示停机报告。实际防护状态看网络锁，不能从检测报告推断。
- 实际启动或切换被拦时，网络操作返回 `runtime_failed`。查看 `host.snapshot().result.error` 和报告。收到 `confirmation_required` 时展示本次风险，用户明确同意后把报告编号传给**原操作**。例如 `control.request_core(true, check.id)`、`control.request_restart_core(check.id)`、`control.request_tun(enabled, check.id)` 或 `control.request_protection(false, check.id)`。取消时不发请求。不要自动重试或持久化编号。
- 每次预查生成新编号。只接受同一宿主上一次预查的编号，并复核配置版本、目标和脱敏报告。更换本地占用进程或修改配置后，旧确认失效。报告不会保存远端代理地址、PAC URL 或隧道身份，同类远端设置之间的变化可能呈现为相同报告。
- `suggested_mixed` 和 `suggested_controller` 为零时无建议。界面可以让用户选用候选值。混合端口由配置提供，控制端口由宿主 `Options` 指定。检测器不修改它们。建议值避开观测到的绑定和已知本地代理端点，不能保证端口仍可用。

## 判定与联动

| 判断 | 普通模式 | 防泄漏模式 |
| --- | --- | --- |
| 端口重叠、端口表不完整、首跳指回自身、系统代理指向控制端口 | 拦截 | 拦截 |
| 其他本地代理、远端代理、异常或悬空的手动配置、已配置 PAC | 启动前需确认，运行中提示 | 拦截 |
| 其他隧道获选、路由存在竞争、活动网卡 DNS 指向回环或其他隧道、代理或路由与 DNS 状态不明 | 启动前需确认，运行中提示 | 拦截 |
| 仅启用系统代理自动检测 | 提示 | 提示 |
| 自有监听缺失、绑定范围错误或受管 TUN 失去主路由 | 拦截 | 拦截 |

`Decision::clear` 可以包含提示。只有 `confirm` 允许确认，`block` 不可跳过。运行中和停止后的 `warn` 不需要确认。启动初期允许监听和路由在启动预算内就绪，新出现的普通警告需要重新确认。稳定运行后随健康检查复核，默认间隔 1.5 秒。保护期间发现阻断项会先撤销本代授权，再停热点和共享，最后清理自有子进程，保持网络锁阻断。

重启、切换 TUN、解除保护在拆除有效会话前检查候选配置。预查拒绝时保留旧会话。停热点和准备内核文件可能耗时，实际切换前再次检查。切换开始后环境仍可能变化，不能保证故障时恢复旧会话。主动开启防泄漏优先建立阻断，主动停机不需要确认。

## 数据来源与局限

- [mihomo 混合监听](https://github.com/MetaCubeX/mihomo/blob/Meta/listener/listener.go#L422-L472)同时使用 TCP 和 UDP。[关闭 LAN 时绑定 IPv4 回环](https://github.com/MetaCubeX/mihomo/blob/Meta/listener/listener.go#L674-L683)。控制接口只用回环 TCP。按地址、协议和端口比对 [TCP 监听表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable)和 [UDP 绑定表](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedudptable)。进程名只作提示。端口表不能证明双栈选项、端口复用、排除范围或未来的绑定结果，IPv6 通配按可能覆盖 IPv4 处理。
- [当前用户代理设置](https://learn.microsoft.com/en-us/windows/win32/api/winhttp/nf-winhttp-winhttpgetieproxyconfigforcurrentuser)只保留回环端点和状态标记。不下载或执行脚本，不发起 WPAD、DNS 查询或试连。手动配置含凭据、歧义或不支持的语法时整条标为异常。后台不写系统代理，退出时也不会覆盖第三方设置。应用自己的代理、浏览器扩展和 PAC 实际返回值可能不可见。
- [路由表](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getipforwardtable2)按地址前缀及接口和路由的总跃点数分析。检查 IPv4，以及配置启用的 IPv6。区分自有 TUN、活动隧道、竞争路由和普通虚拟网卡，覆盖默认路由及拆分路由。自有 TUN 至少要在所需地址族各获得大范围公网路由。严格 TUN 仍须通过原来的独立路径校验。适配器 DNS 设置不能证明应用实际使用的解析器。
- 首跳检查只判断直接拨号的明确回环或同一绑定地址，不推测域名解析和其他程序的转发链。检测无法识别所有透明代理、驱动转发和按应用分流，也不能替代网络锁。

## 离线联调

单独链接 `fc::core_conflicts` 并包含 [core_conflicts.h](include/fc/core_conflicts.h)，用合成的 `Target` 和 `Observation` 调用 `conflict::analyze`。默认的采集状态是未知。完整示例见[判定测试](tests/conflicts.cpp)、[代理解析](tests/conflict_proxy.cpp)、[路由测试](tests/conflict_routes.cpp)和[控制器联动](tests/manager.cpp)。真实系统采集只编入 `fc::core_windows`。
