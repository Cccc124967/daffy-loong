# daffy-loong 在 macOS 上的构建与本机验证

## 桌面客户端

默认目标编译 `ui/main.jmn`，与 Windows 共用首页、订阅与节点、统计与测试、配置、日志和设置，以及线路图、配置生成、热重载和内核状态机。当前验证平台为 WSM 的 Intel macOS，使用公开版 JMN SDK。本机开发构建尚未签名公证或打包可分发的运行库。

- macOS 默认选择 Metal。旧版偏好在首次升级时也按 Metal 读取，手动切换后记住新的选择。创建窗口时若 GPU 初始化失败，JMN 可回退到软件光栅。「设置」和「关于」显示实际使用的渲染后端。
- 「内核管理 → 重新检测」只检查本地内核和监护程序的文件是否存在。界面显示要求的内核版本，启动时再校验映像。安装、更新均需手动完成。桌面自动更新只保存偏好。
- 「设置 → 钩子与定时器」可分别配置事件脚本和本次运行的一次性倒计时。收起到菜单栏后继续计时，退出后取消。到点可以切换系统代理或 TUN、退出，或启动可信的本机文件。
- 「连接中断时」在本程序接管系统代理或受管 TUN 就绪后监控。macOS 的网络路径从可用变为不可用、内核巡检失败、隧道异常等共用一次断线记录。另可手动开启「自动检测当前线路」，通过受管监听访问三个固定站点，条件见[使用说明](../README.md#L358)。本轮尚未在 macOS 实机验收。
- 启动后可预热受管内核，混合端口为 `127.0.0.1:17891`，鉴权控制端口为 `127.0.0.1:17892`。面板显示已就绪不代表系统已接管。
- 系统代理按活动网络服务保存 HTTP、HTTPS、SOCKS、PAC 和自动发现相关设置，只改受管字段。正常关闭、应用崩溃或下次启动时可恢复，保留其他程序后来改动的协议组。
- TUN 使用独立的 utun 接口。内核管理器验证 PID、端口、实际配置、网卡索引和路由。专用监护进程在桌面端退出、崩溃或通信管道断开时终止子进程，避免残留隧道。
- 系统代理写入及 TUN 启动使用客机现有的 `sudo -n` 权限。不要运行整个 GUI 为 root。脚本不创建登录项、不改 sudoers。权限不足时请先保持两个开关关闭，检查安装路径、端口和管理员授权。
- 数据目录为 `~/Library/Application Support/daffy-loong`。默认密钥保存在钥匙串中。WSM 临时签名版指定 `FC_MAC_DEVELOPMENT_KEYFILE=ON`，将密钥存为当前用户独享的 0600 文件。两种构建的密钥标记不同，不允许覆盖彼此的数据。不要公开数据目录、日志或订阅快照。
- 当前只支持已固定摘要的 Intel 版内核，桌面和内核自动更新尚未接入 macOS。支持本机的 `.py`、`.sh` 和 `.app`，禁止选择程序自身和符号链接。Windows 专属的系统服务、热点共享和防泄露阻断不在此构建内。[局域网 TCP 共享](lan-sharing.md)已接入通用编译和监听核对流程，本轮未在 macOS 构建或实测。读取不到提权进程的连接时暂停设备通知。订阅下载支持静态代理或直连，尚不执行 PAC 脚本。

## 构建

在 WSM 的源码根目录打开终端。使用 Xcode Command Line Tools、CMake 3.28 以上、Ninja、Python 3.9 以上、OpenSSL 3、Vulkan SDK 及对应架构的 JMN Public SDK 0.6.1。下面的路径对应本机环境。

```sh
export PATH="$HOME/Tools/bin:$PATH"
export CC=/usr/bin/clang CXX=/usr/bin/clang++
export VULKAN_SDK="$HOME/VulkanSDK/1.4.370.0/macOS"
export JMN_SDK_ROOT="$HOME/JMN_Public_0.6.1/sdk/current"
export OPENSSL_ROOT_DIR="$HOME/Tools/openssl-3.5.10"
cmake -S . -B build/full -G Ninja -DCMAKE_BUILD_TYPE=Release \
    -DJMN_SDK_ROOT="$JMN_SDK_ROOT" -DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR" \
    -DDAFFY_WSM_GUEST=ON -DFC_MAC_DEVELOPMENT_KEYFILE=ON
cmake --build build/full --parallel 5
cmake --build build/full --target DiagnosticEvidenceTests TraceCoreTests MacReadCommandTests
ctest --test-dir build/full -R '^offline_(DiagnosticEvidenceTests|TraceCoreTests|MacReadCommandTests)$' --output-on-failure
ctest --test-dir build/full -R '^offline_hook_' --output-on-failure
```

上述两个开关仅用于当前 WSM 开发环境。WSM 选项保留 QEMU 管理子网 `10.0.2.0/24` 的直连路由，并允许在保留原有 PAC 的前提下预热本地内核。其他网络环境请关闭这一选项。

单独运行平台无关的内核测试，可使用以下命令。

```sh
cmake -S core -B build/core -G Ninja -DCMAKE_BUILD_TYPE=Release -DJMN_SDK_ROOT="$JMN_SDK_ROOT"
cmake --build build/core --parallel 5
ctest --test-dir build/core -R '^offline_' --output-on-failure
```

## 独立探测与连接追踪

完整构建会把 `daffy-probe` 放在 `daffy-loong.app/Contents/MacOS/`，请保留整个应用包。探测由「统计与测试 → 网络诊断」手动发起，详见[结果的判读方法](../README.md#网络诊断与连接追踪)。

仅在独立的 WSM 验收构建启用 `DAFFY_MAC_ACCEPTANCE=ON`。其中的 `--accept-probe <出口索引> <跳板索引或 -1> <目标编号>` 复用验收订阅和运行配置编译器。目标 0 为 Cloudflare，1 为 ChatGPT。命令启动一个只监听本机的真实内核，访问选中的公网目标，通过桌面控制器核实连接匹配状态和出口别名，退出时关闭探测及内核。它不切换系统代理或 TUN，不输出公网 IP、节点凭据或完整订阅地址。正常分发构建保持此选项关闭。

同一验收构建下，`--accept-probe-rule` 接收相同的三个参数，额外检查内存中指定的域名规则。已有选中的双跳线路时，`--accept-probe-selected <目标编号>` 验证这条线路，`--accept-probe-relay <目标编号>` 只验证该线路的订阅首跳。两者均使用临时域名规则，不改动客户端中已保存的选择。内核上报出口别名也不能单独证明跳板转发成功。

### 分项验证接管

只有同时启用 `DAFFY_MAC_ACCEPTANCE` 与 `DAFFY_WSM_GUEST` 的桌面验收构建提供这组命令。**命令会真实切换客机的代理和路由。** 本轮在 WSM 客机中使用已导入的真实订阅、临时规则和单跳节点。未使用用户保存的整份 YAML，也未保存临时选择。请勿在 Windows 主机或依赖被测隧道的远程会话中运行。

在 WSM 中先确认客户端与内核已退出，开关处于关闭状态，管理连接通过排除网段走 `en0`，并保留独立的恢复通道。用 `--accept-catalog` 确认当前订阅索引。每次只执行 `--accept-takeover <节点索引> <system|tun|both|both-tun-first> [dual-stack]` 的一种组合。`both` 先开系统代理，`both-tun-first` 先开 TUN，均按逆序关闭。可选的 `dual-stack` 在临时配置中启用 IPv6 并指定 TUN IPv6 地址。每组前后核对系统代理含 PAC 与自动发现、默认与分段路由、utun 接口、管理连接、程序进程和监听端口。遇到残留连接占用时等待释放，不跳过冲突检查。

单轮 `--accept-takeover` 的公网探测串行执行。首个请求立即开始，此后每次探测结束再随机等待 5–30 秒，精度为毫秒，包含原生 NSURLSession 请求与独立探测。等待期间持续核对内核、代理和隧道，状态改变或收到 HTTP 429 后停止本轮。双开时随机决定 Cloudflare 的两种入口谁先测，ChatGPT 使用相反的顺序。关闭入口的本地检查不占用间隔。该设置不改变日常手动探测或程序流量。

`pace plannedMs` 为本次抽取的等待时间，`waitedMs` 为实际等待时间。探测进程保留连接供采样、系统调度和请求本身的耗时另计。双开最多随机等待五次，使用外部看门狗时应给启动、检查与恢复留出时间，本轮使用 360 秒的整轮上限。单次请求的超时保持原值。

| 观察项 | WSM 实测结果 |
| --- | --- |
| 系统代理单开 | 原生 NSURLSession 报告使用代理。独立探测按 CFNetwork 对目标的选择发出，两个目标均取得过 HTTPS 入站、域名规则、所选出口和 HTTP 200 回显 |
| TUN 单开 | 普通 IPv4 套接字不使用代理，两个目标均取得过 TUN 入站、MATCH、所选出口和 HTTP 200 回显 |
| 双开 | 同一轮访问 Cloudflare 时，遵循系统代理与普通 IPv4 套接字分别经 HTTPS 和 TUN 入站，均有 HTTP 200 回显。另一次访问 ChatGPT 时也观察到这两条路径 |
| 直连和指定分流 | 回环临时服务收发随机数据，唯一连接命中 `127.0.0.0/8` 的 DIRECT。系统代理的目标域名命中指定规则。普通套接字按目标 IP 匹配到兜底规则，最终选中同一个订阅节点 |
| DNS | TUN 与双开均确认指定 UDP 53 请求从自有 utun 发出并得到本轮随机域名的预期答案。macOS 默认解析没有得到同一答案。默认 DNS 位于排除的管理网段，系统也可能自行处理 `.invalid`。默认解析路径未确认 |
| IPv6 | 客机未观察到可用的隧道 IPv6 地址，显式双栈配置也未完成 IPv6 回显。不回退到 IPv4 冒充成功 |
| 多跳 | 已保存线路与其首跳单测均未获得回显。另选两组订阅节点组合时有出口别名，但没有跳板记录和成功回显，无法确认真实逐跳转发 |

表中汇总多轮观察。较早的双开测试出现过健康检查超时，另有上次运行的连接短时占用端口。仅 WSM 桌面构建将进程、监听、路由与控制接口的整轮检查预算从 1.2 秒调整为 3.5 秒。随后用两个单跳节点复测五轮，含一次系统代理单开、两次 TUN 单开、两次双开。五轮均恢复了原网络状态，未再观察到健康检查超时。

| 加入随机间隔前五轮的独立 HTTPS 请求 | 匹配入口、节点且回显成功 | 匹配入口但无有效回显 | 未取得唯一匹配且无回显 |
| --- | --- | --- | --- |
| 系统代理 | 5 | 0 | 1 |
| 普通 IPv4 套接字 | 2 | 2 | 4 |

另有 3 次原生 NSURLSession 请求均报告使用系统代理并返回 HTTP 200。样本来自两个固定目标，数量小，不能据此估算日常成功率。两次双开中，一次两个入口都取得回显，另一次只有系统代理取得回显。未匹配样本的失败位置未确定。验收未采集绕过代理的公网 IP 基准。

**随机间隔复测** 使用同一个订阅单跳节点。下面的间隔来自 `waitedMs`，不含请求耗时。

| 开关顺序 | 实际等待（秒） | 结果 |
| --- | --- | --- |
| 仅系统代理 | 17.096、5.128 | 原生请求先超时。独立请求在 Cloudflare、ChatGPT 均取得唯一匹配和 HTTP 200 |
| 系统代理后开 TUN | 未开始 | 两次均在 TUN 切换阶段结束，其中一次报告内核超时。未发出本轮公网探测 |
| TUN 后开系统代理 | 9.805、18.942、20.482 | 原生请求、Cloudflare 的 TUN 和系统代理请求均返回 HTTP 200。随后探测 ChatGPT 时内核状态变化，报告控制接口超时，停止剩余探测 |

此次未收到 HTTP 429。切换阶段的故障发生在发出探测请求之前。现有样本不能判断目标是否限流。各轮结束后已核对客机系统代理、路由、utun、SSH 管理通道和进程恢复。

出现 `matched=1` 但没有回显时只确认入口。路径编号 1、2、3 分别对应系统代理、普通 IPv4 和普通 IPv6，目标编号与独立探测相同。退出码 0 表示所测项目都通过，27 表示主要入口有成功样本但其他项目未确认，24 表示主要检查未通过。其余非零码需要检查启动、切换或恢复状态。

### 内核健康检查分段计时

WSM 验收命令 `--accept-takeover` 为每次启动、重载或定期巡检输出一行 `health`。正式程序默认关闭采集。只记录固定步骤名、耗时和错误枚举，不包含配置、命令行或响应正文。

- `phase` 区分 `startup`、`reload`、`monitor`。`budget_us` 是进入本次计时时距共同截止时间的微秒数，`elapsed_us` 是实际耗时。
- `steps` 按步骤结束顺序排列，每条依次记录层级、步骤名、开始偏移、结束偏移和结束时剩余预算，时间单位均为微秒。负数表示已超时。外层包含内层耗时，不能重复累加。单次检查保留最后 256 项，`dropped` 标明丢弃数量。
- `version.get` 和 `configs.get` 包含预算检查。只有进入 `curl.perform` 才实际尝试 HTTP 请求。旧版 `task.read` 和 `task.wait` 分别计时输出读取和等待进程退出。新版 `mac.socket_snapshot` 记录端口快照，`mac.listener` 记录每个控制请求前的归属校验。

**2026-12-30 双开复测**。同一订阅单跳节点，两轮均先开 TUN 再开系统代理，保留 5–30 秒随机间隔与 3.5 秒巡检预算。每轮启动检查两次均成功，此后前 33 次巡检成功，第 34 次超时，未丢失步骤。

| 计时项 | 第一轮 | 第二轮 |
| --- | ---: | ---: |
| 前 33 次巡检耗时中位数 | 217.44 ms | 239.01 ms |
| 前 33 次端口检查读取输出中位数 | 22.85 ms | 23.21 ms |
| 第 34 次巡检耗时 | 29.588 s | 30.197 s |
| 其中端口检查等待 `sudo lsof` 输出 | 29.458 s | 30.054 s |
| 同一查询的进程启动 / 读取后等待退出 | 0.51 / 63.06 ms | 0.53 / 69.67 ms |

两次均在 `conflicts → inspect → mac.ports → lsof.sudo → task.read` 耗尽预算。`readDataToEndOfFile` 同步等待输出关闭，3.5 秒截止时间不能中断这次读取。随后 `version.get` 检查剩余时间就返回了 `Error::timeout`，该次未请求 `/version` 或 `/configs`。第二轮只读抽样中同时出现多组 `sudo → lsof → lsof`，末级进程长时间显示 `U`。尚未确定系统内具体等待对象或并发的影响。

两轮原生请求和 Cloudflare 的 TUN 请求均返回 HTTP 200。第二轮 Cloudflare 系统代理请求在巡检正常期间匹配到入口但未取得回显，10 秒超时。两轮的 ChatGPT 探测均未取得有效结果。未收到 HTTP 429。两轮均在关闭 TUN 阶段返回 26，退出后核对系统代理、路由、utun、管理连接、进程和监听均已恢复。上述结论仅覆盖该开关顺序下的巡检超时。

### 移除 lsof 后的两轮双开复测

2026-12-30 在 WSM 的 Intel macOS 上，两轮均用同一份真实订阅的单跳节点和内存规则，先开 TUN 再开系统代理，按逆序关闭。保留 3.5 秒巡检预算，公网探测串行执行，随机间隔 5–30 秒。验收在开始探测时另记一份计数。正常情况下即使请求提前完成，也继续观察到至少 90 秒且新增至少 45 次巡检，等待截止点为开始探测后 130 秒。探测本身可能更久。等待期间没有追加公网请求。

| 指标 | 第一轮 | 第二轮 |
| --- | ---: | ---: |
| 双开探测与观察时长 | 90.060 秒 | 134.448 秒 |
| 观察期间新增巡检 | 56 | 83 |
| 本轮全部运行巡检成功 | 57/57 | 84/84 |
| 第 34 次巡检 | 65.033 ms | 48.011 ms |
| 其中端口快照 | 29.705 ms | 14.008 ms |
| 中位数 | 53.703 ms | 52.318 ms |
| P95 | 71.913 ms | 70.398 ms |
| 最大值 | 79.423 ms | 104.232 ms |

与此前一样，第 34 次从本轮第一条 `phase=monitor` 起算。每轮首次巡检在双开稳定等待期间完成。141 次运行巡检均执行了两次控制请求，无计时截断。两轮各有一次原生代理请求、两次系统代理探测和两次 TUN IPv4 探测返回 HTTP 200。8 次独立 IPv4 探测均匹配所选出口，目标为 Cloudflare 和 ChatGPT。回环 DIRECT 与指定 UDP 53 均通过。系统默认 DNS 没有得到预期答案，TUN 没有可用 IPv6 地址，两轮均以 27 结束。两轮均正常释放，退出后代理含原 PAC、DNS、路由、接口与管理通道回到原状态，无残留进程或监听。未复测先开系统代理的顺序。

桌面巡检、控制器归属、系统代理与独立探测共用 `libproc` 的 TCP 监听和未连接 UDP 套接字快照。当前用户看不到高权限 TUN 子进程时，用 `sudo -n` 调用固定的 `daffy-core-guard sockets`。它只查询由安装位置的监护程序启动的自有内核，检查 PID、程序路径、父进程和启动时间。无法核实归属时拒绝使用，禁止把缺失的快照当作端口空闲。单次快照最多等待 500 ms，路由命令最多等待 250 ms，读取与退出共用各自的截止时间。控制请求的剩余预算扣除归属检查耗时。

## 安装桌面内核与应用

使用 [mihomo v1.19.36 官方发行版](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.36) 中的 `mihomo-darwin-amd64-v1-v1.19.36.gz`。以下下载只在首次准备时需要。二进制、运行密钥、日志和用户配置均在源码树以外。

```sh
(
    set -eu
    umask 077
    dir="$(mktemp -d)"
    file=mihomo-darwin-amd64-v1-v1.19.36.gz
    curl -q --proto '=https' --proto-redir '=https' -fsSL \
        "https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/$file" -o "$dir/$file"
    echo "727873a0c8d978bee015dfd2c14d89dac65b8b8e64b4e9af269566d50800d527  $dir/$file" | shasum -a 256 -c -
    gzip -dc "$dir/$file" > "$dir/mihomo"
    sh tools/macos/install_core.sh "$dir/mihomo" build/full/daffy-core-guard
)
```

安装脚本检查解压后的内核摘要，安装到 `/Library/Application Support/daffy-loong`，文件归 root 所有，执行文件权限为 0755。启动前再次校验内核。配置和控制密钥只经匿名管道交给进程。桌面应用可直接从构建目录运行。升级旧版时需同步更新监护程序，旧版本不支持套接字查询。WSM 开发构建在复制并签名探测程序后重新签署和验证整个应用包，仍为本地临时签名。

```sh
codesign --verify --deep --strict build/full/daffy-loong.app
open build/full/daffy-loong.app
```

若异常退出，先等监护进程完成回收，再重新打开应用触发系统代理恢复。可用 `scutil --proxy`、`scutil --dns`、`route -n get 1.1.1.1` 检查，避免直接重置用户原有代理或删除别的 VPN 接口。

## 可选的本地回环实验

以下小面板仅用于不访问外网的回归测试，使用单独目录构建。它和桌面程序占用相同端口，运行前先退出桌面应用。切回桌面前先执行 `~/.local/bin/fc-mihomo stop`。

```sh
cmake -S . -B build/lab -G Ninja -DDAFFY_MAC_LAB=ON -DCMAKE_BUILD_TYPE=Release \
    -DJMN_SDK_ROOT="$JMN_SDK_ROOT" -DOPENSSL_ROOT_DIR="$OPENSSL_ROOT_DIR"
cmake --build build/lab --parallel 5
ctest --test-dir build/lab -R '^offline_' --output-on-failure
/usr/bin/python3 tools/macos/prepare_lab.py '/Library/Application Support/daffy-loong/mihomo'
```

准备脚本再次校验解压后的摘要，在 `~/.local/share/daffy-loong/wsm-mihomo` 保存内核、控制脚本与权限为 0600 的独立 YAML。它不会替换已有的无关命令。需要更新脚本时，停止测试实例并以该目录内的 `bin/mihomo` 为参数重新执行准备脚本。重建应用无需重装内核。

### 实验面板运行与验收

```sh
app="$PWD/build/lab/daffy-loong.app"
exe="$app/Contents/MacOS/daffy-loong"
~/.local/bin/fc-mihomo start
"$exe" --check
open "$app"
```

内核只在当前图形登录会话的 launchd 域中注册。断开 SSH 或关闭控制窗口后仍可使用，未安装登录自启动项。再次登录后使用窗口或 `~/.local/bin/fc-mihomo start` 启动。混合端口为 `127.0.0.1:17891`，控制接口为 `127.0.0.1:17892`，密钥保存在本机测试目录中。只需查看状态时使用 `~/.local/bin/fc-mihomo status`。

两跳测试会临时替换测试实例的内存规则，请使用专用实例。测试在回环上创建临时 HTTP 服务和两个独立内核，通过 `--route` 调用 C++ 连线图与 YAML 编译器生成两跳配置。它核对 HTTP、SOCKS5、热重载拒绝、两跳转发和中转断开时的拒绝，最后重新应用原始配置，检查进程未变。临时进程随测试结束而关闭。意外中断时可用 `reload` 重读磁盘配置。

```sh
~/.local/bin/fc-mihomo test "$exe"
~/.local/bin/fc-mihomo reload
~/.local/bin/fc-mihomo stop
```

这是本机开发构建，采用临时签名，依赖本机的 Vulkan 动态库。不要随项目分发本地 SDK 和开发构建。公开发布前需单独核对 SDK 授权、依赖许可、签名和公证。
