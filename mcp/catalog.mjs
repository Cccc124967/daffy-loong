// These small schemas are both the MCP contract and a runtime allowlist.
// Extra request fields are rejected. Extra desktop fields never cross stdio.
const bool = { type: 'boolean' };
const integer = (minimum, maximum) => ({ type: 'integer', minimum, maximum });
const count = integer(0, 0xffffffff);
const choice = (...values) => ({ type: 'string', enum: values });
const pattern = (source, maxLength) => ({ type: 'string', pattern: source, maxLength });
const decimal = pattern('^(0|[1-9][0-9]{0,19})$', 20);
const version = pattern('^(v[0-9]{1,10}\\.[0-9]{1,10}\\.[0-9]{1,10})?$', 33);
const hexId = pattern('^[0-9a-f]{32}$', 32);
const ticket = hexId;
const action = choice('check', 'download', 'install', 'rollback');
const state = choice('pending', 'declined', 'expired', 'stale', 'submitting', 'submitted', 'rejected', 'unknown_result');
const object = (properties, required = Object.keys(properties)) => ({
  type: 'object', properties, required, additionalProperties: false,
});
const empty = object({});
const page = object({ offset: integer(0, 1_000_000), limit: integer(1, 100) }, []);
const listing = fields => ({
  revision: decimal, total: count, offset: count,
  items: { type: 'array', maxItems: 100, items: object(fields) },
});
const proposal = {
  ticket, action, revision: decimal, current: version, target: version,
  target_policy: choice('check_only', 'latest_at_download', 'verified_package', 'previous_install'), state,
};
const boardId = integer(0, 1_000_000);
const ordinal = integer(1, 1_000_000);
const port = integer(-1, 1_000_000);
const endpoint = {
  endpoint: ordinal, region: pattern('^([A-Z]{2})?$', 2),
  protocol: choice('vless', 'vmess', 'trojan', 'ss', 'socks5', 'hysteria2', 'http', 'https', 'other'),
  udp: bool, delay_ms: count, speed_mbps: { type: 'null' }, catalog_group: count, local: bool, retired: bool,
};
const boardSummary = {
  board: boardId, kind: choice('draft', 'saved', 'single'), selected: bool, pin: integer(0, 4),
  editing_board: boardId, complete: bool, steps: count, pools: count,
  entry_step: count, exit_step: count, exit_kind: choice('empty', 'fixed', 'pool'), exit_endpoint: count,
};
const metrics = choice('simulated', 'snapshot');
const wirePage = fields => ({ ...listing(fields), view: choice('home_preview'), metrics });
const wireInput = (fields, required = Object.keys(fields)) => object({ ...fields, ...page.properties }, required);
const wireHelp = '仅首页预览，不能推断真实代理流量。simulated 表示演示数据，snapshot 表示宿主快照。delay_ms=0 表示没有有效延迟，带宽未测时 speed_mbps 为 null。offset 从 0 开始，默认 25 项。过期时重新查询 list_wire_boards。';
const strategyHelp = 'fastest 按成员顺序，latency 优先最低正延迟，同分或无有效延迟时按原顺序。摘线成员不参与，退役成员排在最后。';
const ids = { type: 'array', items: ordinal, maxItems: 128, uniqueItems: true };
const pool = object({
  kind: choice('pool'), strategy: choice('fastest', 'latency'),
  members: { ...ids, minItems: 1 }, unplugged: ids, collapsed: bool,
}, ['kind', 'strategy', 'members']);
const position = kind => ({ oneOf: [object({ kind: choice(kind), endpoint: ordinal }), pool] });
const planInput = object({
  revision: decimal,
  relays: { type: 'array', items: position('node'), maxItems: 31 },
  exit: position('fixed'),
});
const editInput = object({
  ...planInput.properties, board: ordinal,
  exit: { oneOf: [object({ kind: choice('keep') }), ...planInput.properties.exit.oneOf] },
}, ['revision', 'board', 'relays']);
const routeFields = {
  exit_kind: choice('fixed', 'pool'),
  exit_endpoint: ordinal, resolved_path: { type: 'array', minItems: 1, maxItems: 32, items: ordinal },
  steps: { type: 'array', minItems: 1, maxItems: 32, items: object({
    step: ordinal, role: choice('relay', 'exit'), kind: choice('node', 'pool'), endpoint: ordinal,
    strategy: choice('none', 'fastest', 'latency'), collapsed: bool, members: ids, unplugged: ids,
  }) },
};
const previewFields = {
  view: choice('home_preview'), metrics, revision: decimal,
  effect: choice('create_and_select'), previous_board: ordinal, ...routeFields,
};
const editFields = {
  ...previewFields, effect: choice('update_in_place'), board: ordinal, exit_policy: choice('keep', 'replace'),
  before: object(routeFields),
};
const historyInput = object({ revision: decimal, board: ordinal });
const rollbackInput = object({ ...historyInput.properties, history_id: hexId });
const rollbackStatusInput = object({ ticket });
const historyFields = {
  view: previewFields.view, metrics: previewFields.metrics, ...historyInput.properties,
  items: { type: 'array', maxItems: 20, items: object({
    history_id: hexId, saved_at_ms: decimal, action: choice('edit', 'rollback'), available: bool,
    resolved_path: { type: 'array', maxItems: 32, items: ordinal }, exit_kind: routeFields.exit_kind,
  }) },
};
const rollbackFields = { ...editFields, effect: choice('restore_in_place'), history_id: hexId };
const reviewFields = {
  ticket,
  state: choice('pending', 'previewed', 'declined', 'expired', 'stale', 'applying', 'applied', 'rejected', 'unknown_result'),
};
const planFields = { ...previewFields, ...reviewFields };
const rollbackHelp = '使用 list_wire_history 返回的 revision、board 和可用的 history_id。before 是当前接线，顶层是拟恢复的接线。exit_policy 按出口完整结构比较。';
const editHelp = '使用 list_wire_boards 的 revision 和自建线路 board。relays 是完整的新中转顺序，空数组移除所有中转。省略 exit 或传 {"kind":"keep"} 沿用原出口及其全部候选。只有用户要求改出口时才显式提供 fixed 或 pool。所有成员含摘线者不可重复。' + strategyHelp;
const planHelp = '先用 list_wire_boards 和 list_wire_endpoints 取 revision 与编号。relays 从本机开始，可为空。exit 必填，固定出口用 fixed。unplugged 是 members 中的摘线子集，至少留一根线。全线路最多 512 个节点，含摘线者，不能重用。' + strategyHelp;

export function checkPlan({ relays, exit }) {
  const seen = new Set();
  for (const step of exit && exit.kind !== 'keep' ? [...relays, exit] : relays) {
    const members = step.members ?? [step.endpoint];
    const off = step.unplugged ?? [];
    if (off.length >= members.length || off.some(id => !members.includes(id)))
      throw problem('invalid_arguments');
    for (const id of members) {
      if (seen.has(id) || seen.size >= 512) throw problem('invalid_arguments');
      seen.add(id);
    }
  }
}

const tools = {
  get_status: {
    description: '查看内核运行状态。running_version 为空表示无已知运行版本。protection_mode 仅表示模式，不证明防泄漏正在生效。',
    fields: {
      phase: choice('stopped', 'starting', 'running', 'stopping', 'failed', 'cleanup_required'),
      tun: choice('on', 'off', 'unknown'), protection_mode: bool, applied_revision: decimal, running_version: version,
    },
  },
  get_core_versions: {
    description: '读取缓存的内核版本和更新能力。current 是已安装版本，运行版本见 get_status。空字符串表示没有已知版本。不会联网检查。申请更新时使用这里的 revision。',
    fields: {
      revision: decimal, current: version, previous: version, latest: version, downloaded: version,
      busy: bool, automatic: bool, can_check: bool, can_download: bool, can_install: bool, can_rollback: bool,
    },
  },
  get_traffic: {
    grants: ['traffic'], description: '读取当前仪表盘来源和会话流量（十进制字节字符串）。系统流量不等于代理流量。连接数未知时为 -1。',
    fields: { scope: choice('core', 'system'), available: bool, down_bytes: decimal, up_bytes: decimal,
      connections: integer(-1, 0xffffffff) },
  },
  get_conflicts: {
    grants: ['conflicts'], description: '只汇总最近一次已有的代理冲突报告。不重新探测。无报告时不能推断没有冲突。',
    fields: { source_report: choice('observed', 'preflight'), decision: choice('clear', 'warn', 'confirm', 'block'),
      notices: count, warnings: count, blocked: count },
  },
  get_config_summary: {
    grants: ['config'], description: '汇总当前已应用的结构化配置。没有完整结构化配置时返回 unavailable，不读取原始 YAML。',
    fields: { revision: decimal, mode: choice('rule', 'global', 'direct', 'unknown'), ipv6: bool, allow_lan: bool,
      dns_enabled: bool, nodes: count, routes: count, groups: count, rules: count },
  },
  list_nodes: {
    grants: ['config'], input: page,
    description: '分页查看节点编号、协议和 UDP 配置。编号从 1 开始，仅在同一配置 revision 内有效。offset 从 0 开始，默认每页 25 项。',
    fields: listing({ index: count, protocol: choice('ss', 'ssr', 'vmess', 'vless', 'trojan', 'socks5',
      'http', 'hysteria', 'hysteria2', 'tuic', 'wireguard', 'snell', 'anytls', 'other'), udp: bool }),
  },
  list_routes: {
    grants: ['config'], input: page,
    description: '分页查看线路编号和跳数。编号从 1 开始，仅在同一配置 revision 内有效。offset 从 0 开始，默认每页 25 项。',
    fields: listing({ index: count, hops: count }),
  },
  list_wire_boards: {
    grants: ['topology'], input: wireInput({ revision: decimal }, []),
    description: '先查接线板目录。active_board 是首页已选，0 号是编辑草稿，editing_board 指向原线路，0 表示未关联。pin 为常用顺序，0 表示未固定。后续查询使用同一 revision。' + wireHelp,
    fields: { ...wirePage(boardSummary), active_board: ordinal, draft_open: bool, endpoints: count },
  },
  get_wire_board: {
    grants: ['topology'], input: wireInput({ revision: decimal, board: boardId }),
    description: '按连线遍历代理链。step 从 1 开始，upstream/downstream 为相邻步骤，0 是本机或出口端口，-1 是断线。from_device/to_exit 表示结构连通性。固定出口算最后一跳，pool 是顺延卡。endpoint 为节点或池优胜者，0 为无。完整线路的 resolved_path 按页拼接，不完整时看 issues 和断点。' + wireHelp,
    fields: {
      ...wirePage({
        step: ordinal, kind: choice('node', 'pool'), role: choice('relay', 'exit', 'pending'),
        upstream: port, downstream: port, from_device: bool, to_exit: bool, endpoint: count,
        strategy: choice('none', 'fastest', 'latency'), collapsed: bool, candidates: count, linked: count,
      }),
      summary: object(boardSummary),
      issues: { type: 'array', maxItems: 6, items: choice('empty_board', 'missing_start', 'missing_exit',
        'disconnected', 'empty_pool', 'no_linked_candidates') },
      resolved_path: { type: 'array', maxItems: 100, items: ordinal },
    },
  },
  list_wire_candidates: {
    grants: ['topology'], input: wireInput({ revision: decimal, board: boardId, step: ordinal }),
    description: '按顺延卡原顺序列出所有候选，共用一个下游。rank=0 已摘线，1 获选，winner=0 无获选。in_path 表示获选且接线完整。首页选择另看 active_board。' + strategyHelp + wireHelp,
    fields: {
      ...wirePage({ ...endpoint, order: ordinal, rank: count, linked: bool, selected: bool, in_path: bool }),
      board: boardId, step: ordinal, strategy: choice('fastest', 'latency'), winner: count, downstream: port,
    },
  },
  list_wire_endpoints: {
    grants: ['topology'], input: wireInput({ revision: decimal }),
    description: '接线板节点目录，含未使用节点。按 endpoint 编号关联路径与候选，仅在同一接线板 revision 内有效，与 list_nodes 编号独立。region 为地区标签，catalog_group 为匿名来源分组，local 表示本地节点。整组拖入顺延卡只复制当时的候选。' + wireHelp,
    fields: wirePage(endpoint),
  },
  preview_wire_plan: {
    grants: ['topology'], input: planInput, fields: previewFields,
    description: '按当前快照试算首页接线方案和每一跳的获选节点，可反复比较。不生成待办、不改变当前线路。' + planHelp,
  },
  propose_wire_plan: {
    grants: ['topology', 'drafts'], input: planInput, fields: planFields, propose: true,
    description: '提交一份独立接线草稿。用户须在桌面预览并确认，120 秒有效。确认后新建并选中首页线路，保留原线路、常用和手工草稿，不下发内核。' + planHelp,
  },
  get_wire_plan_status: {
    grants: ['topology', 'drafts'], input: object({ ticket }), fields: planFields,
    description: '按票据查询接线草稿和状态。只有 applied 表示已保存并选中首页线路。结果未知时先核对桌面，不要重试。不能确认或修改方案。',
  },
  preview_wire_edit: {
    grants: ['topology'], input: editInput, fields: editFields,
    description: '试算对已有线路的修改。before 为原方案，顶层是新方案。比较每一跳和顺延池，检查出口是否保留。不会提交或写入。' + editHelp,
  },
  propose_wire_edit: {
    grants: ['topology', 'edits'], input: editInput, fields: { ...editFields, ...reviewFields }, propose: true,
    description: '提交原地修改申请，有效期 120 秒。桌面用户预览并确认后才保存，保留线路身份、名称、备注、收藏、当前选择，不下发内核。若桌面正在编辑该线路，返回 editing，请先等待用户处理手工草稿。' + editHelp,
  },
  get_wire_edit_status: {
    grants: ['topology', 'edits'], input: object({ ticket }), fields: { ...editFields, ...reviewFields },
    description: '查询已有线路的修改申请及修改前后方案。仅 applied 表示首页已核验保存。状态未知时先核对桌面，不能自行批准或重试。',
  },
  list_wire_history: {
    grants: ['topology', 'history'], input: historyInput, fields: historyFields,
    description: '用 list_wire_boards 的 revision 和自建线路 board 查询最近 20 条接线备份，按新到旧排列。action 表示因编辑或回退而保存旧接线。不可用的备份路径为空。仅首页预览，按当前快照重新选路。',
  },
  preview_wire_rollback: {
    grants: ['topology', 'history'], input: rollbackInput, fields: rollbackFields,
    description: '预览原地恢复接线的差异，不提交申请。' + rollbackHelp,
  },
  propose_wire_rollback: {
    grants: ['topology', 'history', 'edits'], input: rollbackInput, propose: true,
    fields: { ...rollbackFields, ...reviewFields },
    description: '申请原地恢复接线，120 秒内由桌面用户预览并确认。保留当前线路身份与选择，不下发内核。editing 表示需等待用户处理手工草稿。' + rollbackHelp,
  },
  get_wire_rollback_status: {
    grants: ['topology', 'history', 'edits'], input: rollbackStatusInput,
    fields: { ...rollbackFields, ...reviewFields },
    description: '查询本次连接的接线回退申请。仅 applied 表示首页已核验保存。结果未知时先核对桌面，不能自行批准或重试。',
  },
  propose_core_update: {
    grants: ['updates'], input: object({ action, revision: decimal }),
    description: '仅申请检查、下载、安装或回退内核。使用 get_core_versions 的 revision。需用户在桌面端确认，有效期 2 分钟。下载时重新查最新版，target 仅供参考。提交申请不表示已经执行。',
    fields: proposal, propose: true,
  },
  get_proposal_status: {
    grants: ['updates'], input: object({ ticket }),
    description: '查询本次连接的申请状态。submitted 只代表更新管理器已接收，不能证明完成。unknown_result 需核对桌面状态，不要自动重试。',
    fields: proposal,
  },
};

export const grants = [...new Set(Object.values(tools).flatMap(t => t.grants ?? []))];
export const problem = code => Object.assign(new Error('Tool failed'), { reason: code });
export const isProposal = name => Object.hasOwn(tools, name) && tools[name].propose === true;

function checkHistoryReply(params, result) {
  // Each request contains only references, all of which must be echoed back.
  for (const [key, value] of Object.entries(params)) {
    if (result[key] !== value) throw problem('invalid_response');
  }
  if (!result.items) return;
  const seen = new Set();
  for (const item of result.items) {
    if (seen.has(item.history_id) || item.available !== (item.resolved_path.length > 0))
      throw problem('invalid_response');
    seen.add(item.history_id);
  }
}

function project(schema, value, input) {
  const fail = () => { throw problem(input ? 'invalid_arguments' : 'invalid_response'); };
  // The plan unions are disjoint by construction. Validate the chosen branch
  // with its own closed object schema, including nested candidate lists.
  if (schema.oneOf) {
    const branch = schema.oneOf.find(s => s.properties.kind.enum.includes(value?.kind));
    if (!branch) fail();
    return project(branch, value, input);
  }
  switch (schema.type) {
    case 'object': {
      if (!value || typeof value !== 'object' || Array.isArray(value)) fail();
      if (input && Object.keys(value).some(k => !Object.hasOwn(schema.properties, k))) fail();
      const out = {};
      for (const [key, sub] of Object.entries(schema.properties)) {
        if (Object.hasOwn(value, key)) out[key] = project(sub, value[key], input);
        else if (schema.required.includes(key)) fail();
      }
      return out;
    }
    case 'array':
      if (!Array.isArray(value) || value.length > schema.maxItems || value.length < (schema.minItems ?? 0)) fail();
      if (schema.uniqueItems && new Set(value).size !== value.length) fail();
      return value.map(item => project(schema.items, item, input));
    case 'integer':
      if (!Number.isSafeInteger(value) || value < schema.minimum || value > schema.maximum) fail();
      break;
    case 'string':
      if (typeof value !== 'string' || (schema.enum && !schema.enum.includes(value))) fail();
      if (schema.pattern && (value.length > schema.maxLength || !new RegExp(schema.pattern).test(value))) fail();
      if (schema === decimal && BigInt(value) > 0xffffffffffffffffn) fail();
      break;
    case 'null':
      if (value !== null) fail();
      break;
    case 'boolean':
      if (typeof value !== 'boolean') fail();
      break;
    default: fail();
  }
  return value;
}

const reasons = new Set(['invalid_arguments', 'invalid_response', 'unavailable', 'forbidden', 'busy',
  'stale', 'not_found', 'not_ready', 'disconnected', 'timeout', 'cancelled', 'unknown_result',
  'no_change', 'editing', 'too_large']);

export function createCatalog(backend, permissions) {
  const available = new Map();
  for (const [name, spec] of Object.entries(tools)) {
    if (spec.grants?.some(grant => !permissions.has(grant))) continue;
    const read = !spec.propose;
    available.set(name, {
      name, description: (backend.demo ? '【模拟数据，不能执行真实操作】' : '') + spec.description,
      inputSchema: spec.input ?? empty,
      outputSchema: object({ source: choice(backend.demo ? 'demo' : 'desktop'), ...spec.fields }),
      annotations: { readOnlyHint: read, destructiveHint: false, idempotentHint: read, openWorldHint: false },
    });
  }
  return {
    list: () => [...available.values()],
    async call(name, args, signal) {
      const spec = available.get(name);
      if (!spec) throw Object.assign(new Error('Unknown tool'), { code: -32602 });
      try {
        const params = project(spec.inputSchema, args, true);
        if (spec.inputSchema === planInput || spec.inputSchema === editInput) checkPlan(params);
        const data = await backend.call(name, params, signal);
        const result = project(spec.outputSchema, { ...data, source: backend.demo ? 'demo' : 'desktop' }, false);
        if ([historyInput, rollbackInput, rollbackStatusInput].includes(spec.inputSchema))
          checkHistoryReply(params, result);
        return { content: [{ type: 'text', text: JSON.stringify(result) }], structuredContent: result };
      } catch (err) {
        const reason = reasons.has(err?.reason) ? err.reason : 'unavailable';
        return { isError: true, content: [{ type: 'text', text: reason }] };
      }
    },
  };
}
