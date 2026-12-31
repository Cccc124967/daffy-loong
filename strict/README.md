# 严格防泄漏后台

开启后，全机默认阻断。只有受管代理的握手和已确认健康的代理路径可以放行。代理失败、健康检查失效、切换配置失败都会保留阻断。用户必须单独选择「解除网络锁」才允许恢复原网络策略。

**Windows 桌面已接入，默认关闭。** 只有明确确认才会启用。原生 WFP、DNS 清理与解锁工具均只做了编译链接检查。请勿在依赖当前网络的设备或远程会话中试启。详见[Windows 保护和离线恢复](../docs/windows-protection.md)。

下方说明默认严格策略。智能策略只在受管运行副本保留明确 DIRECT 且健康确认通过后，额外给指定内核路径和物理上行放行 IPv4 TCP/UDP，排除远端端口 53 和 853。分流由内核执行，WFP 无法逐条验证域名规则。握手和故障状态没有智能直连许可。

## 接入约定

联动多个开关时统一走[网络控制器](CONTROL.md)，由它串行执行下述底层操作。桌面和托盘都使用同一实例。

- [NetworkLock](include/fc/network_lock.h) 提供同步控制接口和独立监视线程。构造不会探测网络。操作放在受信任的本地控制线程，UI 不应拿到过滤权限或自行发送健康心跳。
- [Policy](include/fc/strict_policy.h) 的内核绝对路径、物理上行 LUID、可选 TUN LUID 和授权代理首跳列表由可信宿主提供。`ProxyEndpoint` 要求明确的 IP、端口和 `Transport::tcp` 或 `Transport::udp`。只填 IP 和端口时默认 TCP。同端口两种传输需分开授权，不能从导入配置自动批准。
- [make_strict_profile](include/fc/strict_profile.h) 可离线预检配置。只有用户明确开启或重新连接时才调用 `arm_profile(lock, source, policy, runtime)`。它先撤销旧许可并建立阻断，再从配置生成严格副本，将授权列表缩减到所需首跳。配置失败也保留锁。先看 `state.enforcement`，再看 `config.error` 和 `state.reason`。
- 独立调用 `arm_profile` 时只有 `Preparation::ready()` 成功才可使用本次 `config.yaml`。禁止合并原 YAML 或重新序列化展示用的 `config.profile`。内核宿主由控制器先阻断，使用 `make_strict_profile`、`begin` 和同一代授权完成启动，无需重复调用 `arm_profile`。
- 默认 `controller_port = 0`，握手阶段仅放行物理首跳。宿主声明控制端口时额外生成五条 IPv4 回环过滤条件，限定 127.0.0.1、TCP 和指定端口，接收层核对内核 App ID。包层不含端口，传输层和 ALE 再限制端口。普通代理入口、TUN 和热点仍然阻断。仅在用户要求解除保护时使用 `begin_control` 准备普通内核，只有回环控制例外，没有物理首跳，不能通过心跳进入在线。解除须核对同一代号和有效期。
- 受管宿主向 `heartbeat(generation, health)` 提交同一实例、严格配置已生效、路由未变、选中链路刚刚代理成功四项证据。有一项失败就撤销许可。监视线程约每秒复核已有规则与接口。握手和在线心跳默认 5 秒过期，可设置为 50 毫秒到 30 秒。发现进程退出、选中代理失败或路由变化应立即通知，不等待超时。
- 关闭代理、急停或已知故障调用 `trip()`。旧的连接代次不能重新放行。显式重新连接会重新确认全部前置条件。仅在用户明确接受解除保护后调用 `disable()`。析构只撤回临时许可。
- 进程重启调用 `inspect()` 检查上次保留的锁。不会恢复旧会话或自动解锁。`snapshot()` 只读上次结果。接口只向本地授权代码开放，不能直接映射为可写网络 API。

| 状态 | 展示建议 |
| --- | --- |
| `unchecked` | 尚未核实 |
| `off` | 本程序的网络锁已解除，其他系统策略仍可能限制网络 |
| `blocked` | 已核实本程序的阻断规则，等待手动重连或解锁 |
| `connecting` | 允许握手所需的首跳与指定控制口。若 `control_only` 为真则只有控制口。应用尚未放行 |
| `online` | 严格代理路径已放行 |
| `unconfirmed` | 无法确认保护。明确显示错误和系统返回码，不能标成已保护或已断网 |

## 节点与首跳授权

网络锁不解析节点协议。它只执行物理首跳的精确授权和受管隧道的绑定。上层[运行时适配器](src/runtime_nodes.h)根据经过验证的节点构建配置，按出口到入口的顺序推导每段传输，多跳只授权物理首跳。保留原有[桌面示例模型](../src/mihomo_profile.h)，省略运行时参数表时仍走无凭据 SOCKS5 TCP 示例。

| 已实现的基础配置 | 单节点物理传输 | 应用 UDP |
| --- | --- | --- |
| HTTP、HTTPS、SOCKS5 | TCP | 拒绝。SOCKS5 的 [UDP 中继由服务端另行协商](https://www.rfc-editor.org/rfc/rfc1928#section-6)，不能据此开放任意端口 |
| VLESS、Trojan，含 TCP、WebSocket 和 gRPC | TCP | 可在代理内承载 |
| Shadowsocks，固定服务端口 | TCP，承载 UDP 时另需授权 UDP | 可选 |
| [Hysteria2](https://v2.hysteria.network/docs/developers/Protocol/)，固定服务端口 | UDP，即便应用只用 TCP | 可选 |

传入 `RuntimeNodes` 时，所有输出节点和线路中的每跳均须按稳定 ID、原始服务器和端口核对。凭据只由受信任的宿主在内存中提供。生成的 `config.yaml` 含凭据，禁止日志、持久化和 UI 回显。`config.profile` 不含凭据。域名首跳可用宿主提供的 `pinned_ip` 固定到独立授权的地址，默认保留 TLS SNI 与 WebSocket Host。未固定的域名首跳、SOCKS5 TLS 域名固定、端口跳跃和无法验证的参数组合不予放行。

严格副本只支持规则模式。关闭 LAN 代理监听，普通规则中的直连改为拒绝，从选择、测速和故障转移组移除直连，空组和全局组封闭。最终兜底始终是 `MATCH,REJECT`。只有运行时参数和节点都明确允许、且所有输出线路均可承载时，才启用 `application_udp`。否则先拒绝应用 UDP，防止[跳过不支持 UDP 的规则](https://wiki.metacubex.one/config/rules/)。物理授权与应用 UDP 开关独立。

[DNS](https://wiki.metacubex.one/config/dns/) 仅保留带明确 IP 的 HTTPS 上游，排除参数、片段和与授权 TCP 首跳重叠的目标。通过独立的单成员组 `FC-DNS` 走代理，优先使用首页线路，其次首个独立节点或被引用的线路。缺少可用上游会拒绝启动。使用 GEOIP 时需事先备好数据，不为更新、订阅和测速另开物理出口。

## TUN 和严格热点

1. 仅本机代理使用 `tun_luid = 0` 且 `create_tun = false`。已有受管 TUN 时直接填它的 LUID。若需要由新内核创建，设置 `create_tun = true` 且初始 LUID 为 0。独立的 `arm_profile` 和内核宿主均只在运行副本生成 [TUN 配置](https://wiki.metacubex.one/config/inbound/tun/)，包含 gVisor、自动路由、严格路由与 DNS 劫持。实际加载会影响系统路由和防火墙，离线测试不加载该文件。
2. `tun_pending` 期间保持握手限制。受信任的宿主核实新内核和网卡归属后，调用 `bind_tunnel(generation, luid)`，再提交健康证据。不能从设备名称猜 LUID。绑定不会延长握手时间，未完成绑定就提交成功心跳会触发阻断。
3. 仅当本次连接已在线且绑定 TUN，才使用 [make_hotspot_guard](include/fc/strict_hotspot.h) 和[热点服务](../hotspot/README.md)启动严格共享。每个热点服务单独创建防护对象，不能跨连接复用。热点预留期间 `disable()` 和重新接入返回 `hotspot_busy`，应先停止热点。急停和代理故障仍会撤销全部临时权限。
4. 只有 ICS 验证通过时，才对热点私有接口和指定 TUN 放行双向 IPv4。两个方向均要求源和目标的 LUID 及接口索引匹配。热点侧 DHCP 和 DNS 仅按私有网卡、真实 RFC 1918 子网、协议与端口限制，另有 DHCP 初始化和广播应答例外，不绑定具体服务进程。禁止热点 IPv6 和物理网卡转发。
5. `hotspot_reserved` 表示不能解锁，`hotspot_allowed` 表示已放行。代理和热点分别续期，任一过期均撤销全部临时许可。热点约每秒核验一次，接入时应为其留出足够的健康超时。正常停热点先撤销转发再停止无线电，保留宿主代理。只有确认热点关闭且共享清空后才释放预留。控制器异常退出后，预留状态不会跨进程保存，重启或使用恢复工具前须先确认系统未残留共享。

## Windows 过滤与恢复

[持久清单](src/windows_manifest.h)在私有子层创建十条无条件阻断，覆盖 IPv4 和 IPv6 的 ALE 连接、接收、出站传输、出站 IP 包和转发五类层。临时许可优先级更高，按[各层可用字段](https://learn.microsoft.com/en-us/windows/win32/fwp/filtering-conditions-available-at-each-filtering-layer)组合约束。物理首跳在连接层要求内核 App ID、指定上行、目标地址、传输协议和端口同时匹配。传输和包层再限制地址与网卡，传输层也核对协议与端口。健康后才开放一般回环流量和可选 TUN。热点未获单独授权时，所有转发继续阻断。

[Windows 适配器](src/windows_firewall.cpp)使用系统全局互斥对象与[固定会话标识](https://learn.microsoft.com/en-us/windows/win32/api/fwpmu/nf-fwpmu-fwpmengineopen0)，防止旧会话未完成清理时误报已阻断。动态许可随持有会话结束而清理。持久阻断随 BFE 启动恢复，详见微软的 [WFP 对象生命周期](https://learn.microsoft.com/en-us/windows/win32/fwp/object-management)。退出应用、崩溃或重启系统都不能作为解锁手段。

**部署前务必在本机留好恢复程序和可用的本地管理员账户。** 确认要解除严格模式时，优先用控制器的 `disable()`。若控制器已退出，才能从本地管理员终端显式运行 `fc-strict-unlock.exe --unlock-fc-strict`。该程序没有启用入口。它在事务中核对固定标识、层、动作、权重等，遇到对象冲突、权限不足或仍被引用会失败。禁止清空全局防火墙。返回码 0 表示已核实本项目的持久规则不存在，1 表示无法确认，2 表示参数错误。

## 尚未验证的边界

- 尚未验证真机 WFP 规则仲裁、既有连接重新授权、崩溃清理时延、内核加载 YAML、实际出口 IP、DNS 或恢复工具。心跳过期是进程内监视，整进程挂起、系统调用阻塞和调度延迟都可能推迟撤销。没有引导期过滤，不能覆盖 BFE 启动前、异常停止或特权篡改。
- WFP 的 App ID 对应程序路径，无法区分同路径进程，也无法从流量元数据判定同一授权端点上是否确实在说代理协议。宿主要保证内核文件、目录、实例、配置和 IPC 的可信性。过滤器只核对本项目的对象。
- TUN 只接受 [Wintun 的接口类型与介质组合](https://github.com/WireGuard/wintun/blob/master/driver/wintun.c#L1015-L1033)。存在允许跨接口发送源地址的非回环网络接口时拒绝 TUN 放行，不修改网卡。物理直连局域网、上行 DNS、上行 DHCP 续租与 IPv6 邻居发现均未开例外，某些网络可能无法连接或续租。
- 未实测 ICS 和 NAT 在不同 Windows 版本上的[转发层接口字段](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/fwpsk/ne-fwpsk-fwps_fields_ipforward_v4_)。字段与受管路径不符时继续拒绝，可能造成客户端无法联网。宿主无法约束客户端自己启用的蜂窝流量和其他网络。
- 真机验证应在可回滚、带独立控制台的隔离 Windows 虚拟机中进行。至少核对双栈抓包、旧连接、断核、首跳断开、换网、睡眠恢复、崩溃重启和离线解锁。未验证前不应将这套代码视为已经可用于高风险环境的防泄漏保证。

## 离线构建与测试

```powershell
cmake -S strict -B build/strict-offline -A x64
cmake --build build/strict-offline --config Release --parallel 4
ctest --test-dir build/strict-offline -C Release --output-on-failure
```

CTest 只运行 `offline_profile`、`offline_lock`、`offline_control`、`offline_preview`、`offline_hotspot` 和 `offline_conditions`。它们使用假数据、内存防火墙、模拟热点和内存中的 SDK 结构，不链接真实 WFP 或热点适配器。主工程可显式构建 `fc_network_control`、`fc_network_preview`、`fc_strict`、`fc_strict_profile`、`fc_strict_hotspot`、`fc_strict_windows` 和 `fc-strict-unlock`，默认桌面目标没有这些依赖。
