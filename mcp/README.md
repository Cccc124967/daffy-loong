# daffy-loong MCP

Windows 桌面版已内置本地 MCP 宿主，默认关闭。使用 Node.js 22 或更高版本，无需安装 npm 包。macOS 暂无桌面宿主。离线示例仍可单独运行。

```text
AI 客户端  ⇄  stdio  ⇄  server.mjs  ⇄  本地 Windows 命名管道  ⇄  fc::mcp::Service
                               ↳ --demo 使用内存样例           ↑ UI 线程发布快照，接收申请
                                                            ↓ 用户确认后保存首页线路或交给更新器
```

## 连接 Windows 桌面版

1. 请保留 `daffy-loong.exe` 旁边的 `mcp/` 文件夹。支持 stdio 的 AI 客户端需要能找到 `node.exe`，Node.js 需自行安装。桌面端不会自动改写客户端配置。
2. 打开「设置 → 窗口与维护 → AI 助手 · MCP → 管理会话」。初次测试保留全部可选权限关闭。点「复制客户端 JSON」，把对应条目合并到客户端的 MCP 配置中。客户端若单独填写命令和参数，分别使用 `command` 和 `args`。移动软件目录或修改权限后请重新复制。
3. 点「开启会话」，让客户端启动或重新连接该服务。两分钟内回到设置，核对 `node.exe` 路径、PID 和授权范围，只允许自己刚发起的可信连接。路径和 PID 只能辨认 Node 进程，不能证明是谁启动的、执行哪个脚本。可疑时直接拒绝。
4. 已连接后先让助手调用 `get_status` 和 `get_core_versions`。这两项不要求启动 mihomo。配对前客户端可发现工具，调用返回 `unavailable`。权限与配置不一致时无法配对，请更新配置并让客户端重新启动 Node。
5. 需要 AI 参与线路设计时，结束旧会话后选择「线路拓扑」。开放「新建线路」「编辑线路」「线路历史」时按需勾选，回退要同时允许编辑和历史。收到申请后，返回同一页点「审核申请」，对照新旧接线、候选、出口或内核动作，再确认本次操作。拒绝、关闭预览或超时均不会提交。线路变更保存后可能立即影响运行中的代理。
6. 点「完成」只关设置页。点「结束会话」、退出桌面程序或退出已配对的 Node 进程会撤销访问，放弃待审申请。已提交的内核任务或已保存的线路不会自动撤回。重新连接需要新进程和新授权。

只读基础配置示例，实际路径由桌面自动生成。

```json
{
  "mcpServers": {
    "daffy-loong": {
      "command": "node",
      "args": ["D:/Apps/daffy-loong/mcp/server.mjs", "--desktop"]
    }
  }
}
```

## 离线示例

从项目根目录运行，使用 Node.js 22 或更高版本，无需安装 npm 包。未指定模式时进程退出。所有模式均无 HTTP 端口。

```powershell
node .\mcp\server.mjs --demo
node .\mcp\server.mjs --demo --allow=topology
node .\mcp\server.mjs --demo --allow=topology,drafts
node .\mcp\server.mjs --demo --allow=topology,edits
node .\mcp\server.mjs --demo --allow=topology,history,edits
```

服务等待客户端通过标准输入发送 JSON-RPC。以下是通用 stdio 客户端配置示例。请按客户端的配置格式调整外层字段，使用本机绝对路径。

```json
{
  "mcpServers": {
    "daffy-loong-demo": {
      "command": "node",
      "args": ["D:/Projects/daffy-loong/mcp/server.mjs", "--demo", "--allow=topology,drafts"]
    }
  }
}
```

可让 AI 试着回答「首页选中了哪条线路？为什么顺延卡跳过了延迟最低的成员？编辑中的草稿断在哪里？」所有示例结果带 `source: "demo"`。示例不能安装、下载或发起网络请求。

## 可见范围

显式启动后，基础工具始终可见。其他工具需要在服务端命令行和桌面会话的 `Grants` 中同时授权。命令行决定工具清单，宿主再次检查每个请求。参数和成功输出都有 JSON Schema，数据字段经过白名单过滤。

| 授权 | 工具 | 返回内容 |
| --- | --- | --- |
| L0 基础 | `get_status` | 内核阶段、运行版本、TUN、保护模式和应用配置修订号 |
| L0 基础 | `get_core_versions` | 缓存的安装版本、上一版本、最新版本、已下载版本、可用动作与更新修订号 |
| L1 traffic | `get_traffic` | 当前仪表盘来源、会话收发字节和连接数 |
| L1 conflicts | `get_conflicts` | 已有观测或预检报告的结论和各严重等级计数 |
| L1 config | `get_config_summary` | 当前结构化配置的模式、IPv6、LAN、DNS 和各项数量 |
| L1 config | `list_nodes`、`list_routes` | 配置内编号、协议、UDP、线路跳数。可选 `offset` 从 0 开始，`limit` 默认 25，最大 100 |
| L1 topology | `list_wire_boards`、`get_wire_board` | 首页已选、常用顺序、草稿、逐跳连线、断点、固定出口或顺延出口 |
| L1 topology | `list_wire_candidates`、`list_wire_endpoints` | 顺延候选的接线状态和排名、匿名节点目录、延迟和退役标记 |
| L1 topology | `preview_wire_plan` | 试算一份方案，返回每一跳和选中的候选。不会产生待办 |
| L2 topology + drafts | `propose_wire_plan`、`get_wire_plan_status` | 将独立草稿提交桌面预览，查询票据与状态 |
| L1 topology | `preview_wire_edit` | 试算已有线路的改动，对比完整的修改前后接线 |
| L2 topology + edits | `propose_wire_edit`、`get_wire_edit_status` | 提交已有线路的修改申请，查询票据与状态 |
| L1 topology + history | `list_wire_history`、`preview_wire_rollback` | 列出目标线路的备份，查看恢复前后的完整接线 |
| L2 topology + history + edits | `propose_wire_rollback`、`get_wire_rollback_status` | 将指定版本提交给桌面用户确认，按票据查询进度 |
| L2 updates | `propose_core_update`、`get_proposal_status` | 创建与查询单个待确认申请 |

L3 网络动作没有入口。没有内核启停、系统代理、TUN、热点、防泄漏修改、任意文件、执行命令或通用控制器转发工具。不会读取原文 YAML、订阅链接、连接明细或原始日志。名称、服务器、端口、节点凭据和控制密钥都不在返回模型中。

- `protection_mode` 仅表示内核模式。不要用它证明网络锁已经生效。`tun: "unknown"` 表示状态未知。
- `scope: "system"` 表示整机流量，不能据此推断代理流量。连接数为 -1 表示未知。字节数和修订号使用十进制字符串以保留 uint64 精度。
- `config` 仅读取当前运行的完整结构化配置。无该配置、仅有 YAML、报告缺失或快照超过 15 秒时，相应工具返回 `unavailable`。接线板独立授权，在内核停止时也能读取。
- 工具错误使用固定原因码。断线、超时、取消时服务不会自动重发。若申请返回 `unknown_result`，请先检查桌面待确认区。取消 RPC 并不能撤销已送达的申请。

## 如何读接线板

四个工具均为只读。`view: "home_preview"` 描述首页模型。接线完整不保证能保存，不证明已应用到 mihomo，也不能用来判断出口 IP 或网络可达性。

- `--demo` 返回 `source: "demo"`、`metrics: "simulated"`。节点和延迟均为内存样例。
- 原生管道返回 `source: "desktop"`、`metrics: "snapshot"`。数据取自宿主发布的首页快照，查询不会发起测速。正式桌面使用当前首页和手工编辑状态，隔离测试宿主只加载样例。
- `delay_ms` 为正数时可用于延迟排名，0 表示没有有效读数。`retired: true` 表示节点已退役。保留字段 `speed_mbps`，当前没有带宽测量值，统一返回 `null`。

| 顺序 | 工具和离线样例参数 | 用途 |
| --- | --- | --- |
| 1 | `list_wire_boards {}` | 取 `revision`、`active_board`、`draft_open`、节点数和线路清单。样例修订号为字符串 `"7"` |
| 2 | `get_wire_board {"revision":"7","board":1}` | 查看已选线路的步骤、结构和本页选中路径。换成 `board: 0` 可看未保存的编辑状态 |
| 3 | `list_wire_candidates {"revision":"7","board":1,"step":2}` | 查看第二步顺延池的所有候选、共用下游、链接状态和获选原因 |
| 4 | `list_wire_endpoints {"revision":"7"}` | 把路径中的编号映射到地区标签、匿名来源分组和协议，也能看到未上板的节点 |

所有列表都支持 `offset` 和 `limit`，从 0 开始，默认 25 项，最多 100 项。用 `total` 判断是否还有下一页。从第一次查询起，后续请求都带同一个 `revision`。收到 `stale` 就丢弃旧页，重新查询目录。会话结束后也要重新取号。接线板编号与 `list_nodes`、`list_routes`、更新器修订号各自独立。

- `board` 从 1 开始，先自建线路，再原生单跳。编辑器打开时，首行额外列出 0 号草稿。草稿不会替换已选线路。`editing_board` 指向原线路，0 表示未关联。`pin` 为首页常用顺序，0 表示未固定。
- `step` 从 1 开始，沿本机出发的线排序，再分别遍历其他片段。`upstream` 和 `downstream` 的正值引用步骤，0 对应本机或出口端口，-1 代表未接线。`from_device`、`to_exit` 只表示该片段有没有连到对应端口。不要根据相邻行推断断开的片段相连。
- `exit_kind` 为 `fixed` 时，停靠节点仍算最后一跳。清空接线后该卡可能仍占着出口，需同时检查 `complete`。`pool` 表示顺延卡本身是出口，`empty` 表示出口空置。`exit_endpoint` 为当前出口节点，0 表示没有获选节点。
- 顺延卡保留原协议的 `strategy` 参数。`fastest` 按成员顺序选择，`latency` 优先选择延迟最低且读数有效的成员。同分或没有有效延迟时按原顺序选择。摘线成员不参与，退役成员排在最后。若所有接线成员都已退役，保留第一位供编辑器修复。
- `collapsed` 只影响显示。候选按 `order` 原顺序分页，`rank` 跨页排名，摘线为 0，获选为 1。`selected` 是池内获选，`in_path` 还要求整条线完整。所有候选共用一个下游。整组拖入时只复制当时的成员，不能从 `catalog_group` 推导今后自动跟随订阅。
- 只有完整接线才有 `resolved_path`，各页按顺序拼接，池只贡献一个节点。空画布、缺少起点或出口、断成多段、空池、全员摘线分别见 `issues`。图中出现环、端口冲突或无效引用时，宿主拒绝发布该接线板，返回 `unavailable`。

**核对示例**　示例板 1 的路径为本机 → JP #1 → KR #7 → DE #6 固定出口。第 2 步按成员顺序选择最靠前的 KR #7。板 2 的顺延池直接作出口，TW #5 虽然延迟最低，但已摘线。KR #7 和 HK #2 的样例延迟同为 10 ms，KR #7 排在前面，因此获选。草稿 0 的第 1、2 步之间断线，出口仍保留，完整路径为空。

## 让 AI 设计线路

[打开离线预览样例](examples/preview.html) 可对比同一组中转搭配固定出口和顺延出口的效果。页面只读，数据来自 `--demo`。模拟服务能试算、接受申请和查询状态，无法代替用户批准，也不会影响软件中的真实线路。

例如向 AI 提出「从香港接入，再按成员顺序选中转，出口固定在德国。先试算，再给我看草稿」。AI 根据 `list_wire_boards` 和 `list_wire_endpoints` 的当次结果选择编号，用 `preview_wire_plan` 比较方案，再用 `propose_wire_plan` 递交选定的参数。下例只适用于模拟目录。

```json
{
  "revision": "7",
  "relays": [
    { "kind": "node", "endpoint": 2 },
    { "kind": "pool", "strategy": "fastest", "members": [7, 5, 4, 3], "unplugged": [5] }
  ],
  "exit": { "kind": "fixed", "endpoint": 6 }
}
```

模拟结果为 HK #2 → KR #7 → DE #6。将 `exit` 换成 `{"kind":"pool","strategy":"latency","members":[6,1]}`，出口就变为按模拟延迟获选的 JP #1。每个池保留完整成员顺序、策略、`unplugged` 和可选的 `collapsed`。即使结果的 `resolved_path` 相同，也要核对各池的候选信息。

- `relays` 从本机开始，允许空数组，最多 31 个中转。每步可以是普通节点或顺延池。最后一跳必须单独指定 `exit`，接受固定节点或顺延池。
- 每池允许 1 到 128 名候选，摘线列表必须是成员子集，至少一人仍接线。全线路最多 512 个节点，同一节点只能出现一次，摘线者也占用编号。服务不接受路径、地址、凭据、原始节点名、覆盖旧组或自动确认参数。
- 试算不影响待办。一次仅保留一份待确认的接线草稿，有效期 120 秒，重复提交返回 `busy`。它与更新申请分别管理。使用 `get_wire_plan_status` 和 `{"ticket":"本次接线申请返回的票据"}` 查看详情。用户改变连线、节点目录或选择后应重新读取并设计。
- `pending` 等待预览，`previewed` 表示桌面已展示，`applying` 表示正在保存。只有 `applied` 表示已保存且重读核对成功。其他终态为 `declined`、`expired`、`stale`、`rejected`、`unknown_result`。结果未知时先核对首页，切勿自动重试。票据中的编号始终属于原修订号，应用后重新读取目录。
- 确认动作是**新建并选中一条首页线路**。桌面生成不重名的「AI 线路 N」，不改旧线路或常用列表，不替换手工编辑草稿，不下发 YAML，不重载、启动或切换内核。若只需比较方案，使用 `preview_wire_plan` 即可。

## 修改已有线路

[打开离线对比](examples/preview.html) 的「修改已有线路」展示了一个保留德国固定出口的例子。先读 `list_wire_boards`，只选 `kind: "saved"` 的自建线路。同一修订号下用 `get_wire_board`、`list_wire_candidates` 核对每一步和完整成员。向 `preview_wire_edit` 提交如下模拟参数。

```json
{
  "revision": "7",
  "board": 1,
  "relays": [
    { "kind": "node", "endpoint": 2 },
    { "kind": "pool", "strategy": "latency", "members": [7, 5, 4, 3], "unplugged": [5] }
  ]
}
```

`before.resolved_path` 为 JP #1 → KR #7 → DE #6，顶层 `resolved_path` 为 HK #2 → KR #7 → DE #6。对比 `before.steps` 和 `steps` 可以看见第二跳改为延迟最低优先，获选成员仍为 KR #7。`board` 指向修改目标，`previous_board` 表示当前首页选择，两者可以不同。`effect: "update_in_place"` 表示确认后原地更新，改备用线路不会切换当前选择。

- `relays` 必填，给出从本机出发的**全部新中转**，省略某一步会移除该步。空数组只保留出口。每个保留的中转池也要填全成员、摘线和折叠状态。
- 省略 `exit` 或传 `{"kind":"keep"}` 会得到 `exit_policy: "keep"`。固定出口保持原节点，顺延出口保留整池的策略、成员顺序、摘线和折叠状态。只在用户要求换出口时传入完整 `fixed` 或 `pool`，此时返回 `exit_policy: "replace"`。
- 上述数量与去重规则包含继承的出口。复用任一候选（含摘线者）返回 `invalid_arguments`。找不到目标自建线路或节点返回 `not_found`，原线路超出预览上限返回 `too_large`，接线未变化返回 `no_change`，旧版本返回 `stale`。0 号手工草稿和原生单跳不能作为目标。
- 模拟线路 #1 正在手工编辑，试算可用，提交返回 `editing`。请等待用户处理手工草稿后重新读目录。要演练完整的提交和查询，可对模拟线路 #2 使用 `{"revision":"7","board":2,"relays":[{"kind":"node","endpoint":1},{"kind":"pool","strategy":"fastest","members":[6,4]}]}`，它保留原顺延出口。
- 将核对过的参数交给 `propose_wire_edit`，再用 `get_wire_edit_status` 携带 `{"ticket":"申请返回的票据"}` 查询。新建与修改共用一个 120 秒的预览名额，状态含义相同，票据不能混用。两者权限独立，`drafts` 无权修改已有线路。没有远程确认工具，模拟服务只能等待或过期。

## 线路历史和回退

[历史回退样例](examples/preview.html) 默认显示模拟线路 #2 的两版接线。出口池的获选者都是 KR #7，恢复后 HK #2 重新摘线，出口池从折叠变为展开，第一跳从 JP #1 换回 US #4。样例完全只读。

桌面通过本模块确认并保存的每次原地修改或回退，都会为目标线路备份**操作前**的接线。每条线路独立保留最近 20 个版本。回退后若想撤销，选择最新一条 `action: "rollback"` 即可。试算、待确认、拒绝、过期、新建线路和在模块外手工修改不会生成历史。以前发生的修改没有追溯备份。

| 步骤 | 模拟调用 | 结果 |
| --- | --- | --- |
| 读取历史 | `list_wire_history {"revision":"7","board":2}` | 每次先读接线板目录。按保存顺序从新到旧返回，最多 20 项，不分页。`saved_at_ms` 是 Unix 毫秒数字符串，`action` 表示当时为什么留下这份备份 |
| 对比接线 | `preview_wire_rollback {"revision":"7","board":2,"history_id":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}` | `before` 是当前接线，顶层是拟恢复的完整版本，`effect` 为 `restore_in_place`。`exit_policy` 按整个出口步骤比较，候选、策略或折叠状态变化也算更换 |
| 提交申请 | `propose_wire_rollback` 使用刚才的三个参数 | 只接受当前版本号、线路编号和历史编号。不能附加自定义接线、文件路径或批准指令 |
| 查询结果 | `get_wire_rollback_status {"ticket":"本次回退票据"}` | 新建、修改、回退共用同一个 120 秒待办，票据分类型。只有桌面显示后用户明确确认才保存，成功后重新读目录 |

- `history` 控制 AI 查看历史的权限。关闭它仍会为原地修改生成本地备份。读取和预览需要 `topology,history`，申请和查询进度还需 `edits`。不要把历史编号当成批准凭证。
- 备份按稳定标识查找线路和节点，恢复普通中转、完整顺延池、成员顺序、策略、摘线、折叠、出口和原卡片坐标。按当前目录重新计算池内获选者。当前名称、备注、常用位置、其他线路和首页选择保持不变。它不会切换或重载内核。
- 必需节点消失或退役时，即使仅是摘线成员，该记录也返回 `available: false` 和空路径。禁止替换成同编号的其他节点。`unavailable` 表示历史不可读或成员不再可用，`not_found` 表示版本不属于目标线路或已被淘汰。`no_change` 表示接线没有变化。手工编辑同一线路时只可试算。确认前若目标或历史有变化，请刷新后重新选择。

### 独立本地恢复接口

独立本地恢复接口仅在隔离测试中使用，当前桌面界面提供的是 AI 提交指定历史版本后由用户审核回退。直接使用 [WireReview](host/wire_review.h) 提供的本地流程。历史列表可在应用线程用 `capture_boards(home, sheet)` 获取快照，再用 `capture_history(home, *boards)` 获取版本。先检查两个可选值，按当前目标 `board` 筛选。绑定稳定的本地 `group.id` 和选中记录的 `id`。

| 桌面事件 | 本地调用 |
| --- | --- |
| 打开历史或选中版本 | `auto review = fc::mcp::desktop::WireReview::prepare_restore(home, sheet, group.id, history_id);`。省略最后一项时取最新版本，不自动跳过失效记录。无返回值时禁用恢复 |
| 已显示对比 | 用 `review->original()` 和 `review->sheet().graph` 展示新旧接线，显示完成后调用一次 `review->shown_local(home, sheet)`，成功才启用「恢复此版本」 |
| 用户点击一次恢复 | 在按钮事件中调用 `review->restore_on_click(home, sheet)`。只有 `PlanState::applied` 表示保存并核对成功。随后刷新首页和历史，如有 MCP 会话则重新发布快照 |
| 用户关闭或换选版本 | 释放旧预览。不要在点击时重新查找最新版本，也不要从轮询回调触发恢复 |

本地预览和 AI 申请的确认方法互相隔离，不能代批。AI 提交的回退沿用下文的 `prepare → shown → confirm` 流程，`review->plan().history_id` 非空时应明确标识「恢复历史版本」并展示出口变化。

### 本地存储和中断处理

历史文件为首页 `preview.ini` 同目录下的 `wire-history.v1`。保存时间、操作类型、随机版本号、稳定标识的摘要、连线和坐标均保存在本机。文件不复制名称、备注、订阅地址、节点凭据、整份首页或 YAML。文件包含版本和 SHA-256 校验，校验用于发现损坏，文件没有加密。上限 16 MiB。文件损坏、无法创建备份或有其他 MCP 写入者时拒绝覆盖线路。

确认时先写入待定备份并重读，再替换首页文件，最后核对并提交历史。若两次写入之间退出，下一次读取时根据首页状态判定备份是否生效。首页仍是操作前接线就忽略待定备份，匹配操作后内容就计入历史，两者都不匹配则停止恢复，保留磁盘文件供核对。MCP 写入者使用同目录临时锁，模块外的写入者不受这把锁约束。

## 内核更新的人工确认

1. 用 `get_core_versions` 取得更新器的 `revision`。这个值与配置的 `applied_revision` 无关。
2. 调用 `propose_core_update`，例如 `{"action":"download","revision":"12"}`。只接受下表动作。桌面同时只保留一份待处理申请，120 秒过期，重复请求返回 `busy`。
3. GUI 显示动作、当前版本、目标含义和剩余时间。只有本地用户事件可调用 `desktop::on_decision`。刷新快照、核对票据及版本后最多提交一次，不会替用户关闭自动更新。
4. 用 `get_proposal_status` 查询 `{"ticket":"申请返回的32位小写十六进制票据"}`。保留本会话最近的一份申请。状态包括 `pending`、`declined`、`expired`、`stale`、`submitting`、`submitted`、`rejected` 和 `unknown_result`。其中 `submitted` 表示管理器已接收，`unknown_result` 表示无法确认是否提交成功。请核对桌面更新状态和版本，避免重复操作。

| 动作 | target_policy | 桌面确认应说明 |
| --- | --- | --- |
| check | check_only | 联网查询，目标为空 |
| download | latest_at_download | 联网重新获取最新版，仅下载和验证。target 是当前缓存的参考版本 |
| install | verified_package | 安装已验证的内存包，不重启运行中的内核 |
| rollback | previous_install | 回到上一安装版本，自动更新开启时不可申请 |

## 桌面端接线

[Windows 构建](../CMakeLists.txt)链接 `fc::mcp`，随桌面输出同步六个 Node 模块。[会话管理](../src/desktop_mcp.cpp)和[设置](../ui/mcp_settings.jmn)只在用户显式开启时建立配对管道。权限锁定到单次会话，同时只允许一个客户端。客户端启动 `server.mjs --desktop` 时按所选权限附加 `--allow=...`，客户端与宿主的权限集合须完全一致。首次等待超时、拒绝或连接失效不会自动转接下一次授权。

[配对](host/pairing.cpp)通过 Windows 提供的进程号、保留的进程句柄和单次令牌关联请求。桌面同意后先发布快照，再通过原进程领取的配对响应传递会话密钥。客户端配置、命令行、剪贴板及持久设置里没有密钥。旧的 `--pipe` 模式保留给已有的私有启动器和隔离测试，桌面配对不依赖 `FC_MCP_SECRET`。

[桌面轮询](../ui/mcp_session.jmn)取自 `HomeAndNodes`，使用[现有运行数据](host/desktop.h)，通常每秒更新。冲突报告按运行实例及配置修订号匹配，失效记录不会当作当前观测。托盘轮询可在编辑器关闭时补发快照。管道线程不读写 UI、系统代理、用户配置或原始 YAML。只有用户主动点击「审核申请」才打开[对比弹窗](../ui/mcp_review.jmn)，线路申请在编辑、同步、保护或代理切换期间会被拦下。

### 接线草稿的桌面确认

开启 `grants.topology` 后，新建按需开启 `grants.drafts`，修改按需开启 `grants.edits`，AI 回退需同时开启 `grants.history` 和 `grants.edits`。客户端按对应权限传入 `--allow`，例如 `--allow=topology,history,edits`。用独立的只读弹层持有 [WireReview](host/wire_review.h)，不要把 AI 方案赋值给正在编辑的 `sheet`，也不要绑定编辑器原本的直接保存按钮。下列步骤由不同的 UI 事件触发，不能在轮询回调里自动串行执行。

| 桌面事件 | 应用线程操作 |
| --- | --- |
| 发现 `service.pending_plan()` | 仅在没有正在展示的审核窗口时调用 `auto review = fc::mcp::desktop::WireReview::prepare(service, home, sheet);`，保留这个对象 |
| 绘制预览 | 用 `review->sheet().graph` 展示新图。`review->plan().board` 为 0 时标明「新建并选中」。非 0 时按 `history_id` 是否为空区分「原地修改」和「恢复历史版本」，用 `WireGraph::from_group(*review->original())` 展示旧图，按 `review->plan().keep_exit` 标出保留或更换出口。展示目标本地名称、两侧完整候选、当前选择和剩余时间。需要布局时用副本 |
| 预览已经显示 | 调用一次 `review->shown(service, home, sheet)`，仅在返回 true 后启用确认按钮 |
| 用户拒绝或关闭 | `service.decline_plan(review->plan().ticket)`，释放当前预览 |
| 用户明确确认 | 仅用当前预览对象调用 `review->confirm(service, home, sheet)`。成功会更新传入的 `home`，按首页现有方式同步视图并重新发布快照。失败或状态不明时刷新首页，不能重复确认 |

桌面从候选编号重建原生 `WireGraph` 并核对每一跳、全部候选和获选路径。宿主用仅在本地比较的身份标记识别节点或同构线路的编号交换。确认前检查票据、修订号、预览时的首页和手工编辑状态，紧邻保存时再读取本地文件。

新建复用 `GroupSheet::save()`。原地修改只替换目标组的接线，保留 ID、名称、备注、常用顺序和可匹配节点及顺延池的坐标。仅在目标原本选中时同步首页路径。用 `config_text` 校验并序列化，再通过 `ini::write` 写入首页预览文件。两种操作都要重读验证。底层首页文件接口不提供跨进程的比较并交换，同一份配置由多实例同时写入时仍有竞争窗口。

宿主使用同用户、同登录会话的本地单实例命名管道。每个会话生成独立随机密钥，双方对消息做 HMAC-SHA256 校验。所有申请共享请求 ID 去重表，每个会话最多接受 4096 个不同的申请请求 ID，达到上限须重建会话。签名验证消息来源和完整性，数据在本机管道内传输，不提供额外加密。

## 离线验证

在 `mcp/` 下运行。第一条只用 Node，第二条用 MSVC x64、Windows SDK 和 JMN SDK 编译隔离的模拟宿主，并执行本机管道测试。SDK 在其他位置时可传 `-Jmn <目录>`。测试使用 `../tests/catalog_seed.cpp` 提供的隔离样例和手工构造的连线，编译现有 `../src/home_model.cpp` 以核对实际候选选择规则。测试不读取或保存用户配置，不启动桌面程序和真实内核。临时产物位于 `.build/`。

```powershell
node --test tests/catalog.test.mjs tests/rpc.test.mjs tests/boards.test.mjs tests/plans.test.mjs tests/edits.test.mjs tests/history.test.mjs tests/pairing.test.mjs
.\tests\native.ps1 -Jmn C:/sdk/jmn/0.6.1
node examples/preview.mjs --check
```

[会话联测](tests/desktop-native.test.mjs)使用真实 stdio 和 Windows 本地命名管道，测试宿主与脚本副本使用独立的 `.Test` 配对通道，内核及更新器使用隔离数据。接线保存测试只在 `.build/wire-test-*` 下运行，子进程独立设置 `LOCALAPPDATA`，宿主检查路径和空目录后才允许保存测试文件。测试结束即清理该临时目录。运行 `node examples/preview.mjs` 可重新生成只读样例页面。

在 VS 开发环境中可另行构建独立静态库。

```powershell
cmake -S . -B .build/cmake -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build .build/cmake --target fc_mcp
```

协议覆盖 [2025-11-25 初始化流程](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) 和 2025-06-18 兼容握手，以及 [2026-07-28 逐请求元数据](https://modelcontextprotocol.io/specification/2026-07-28/basic)、[服务发现](https://modelcontextprotocol.io/specification/2026-07-28/server/discover)和[工具调用](https://modelcontextprotocol.io/specification/2026-07-28/server/tools)。只提供 stdio 工具，单行请求上限 64 KiB，最多 8 个在途调用。
