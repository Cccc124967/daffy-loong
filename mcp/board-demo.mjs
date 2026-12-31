import { problem, checkPlan } from './catalog.mjs';
import { randomBytes } from 'node:crypto';
import { isDeepStrictEqual } from 'node:util';

// This synthetic home preview is independent of the applied profile in demo.mjs.
const revision = '7';
const active_board = 1;
const endpoints = [
  { endpoint: 1, region: 'JP', protocol: 'vless',  udp: true,  delay_ms: 18 },
  { endpoint: 2, region: 'HK', protocol: 'ss',     udp: true,  delay_ms: 10 },
  { endpoint: 3, region: 'SG', protocol: 'trojan', udp: true,  delay_ms: 42 },
  { endpoint: 4, region: 'US', protocol: 'socks5', udp: false, delay_ms: 95 },
  { endpoint: 5, region: 'TW', protocol: 'vless',  udp: true,  delay_ms: 4 },
  { endpoint: 6, region: 'DE', protocol: 'trojan', udp: true,  delay_ms: 80 },
  { endpoint: 7, region: 'KR', protocol: 'ss',     udp: true,  delay_ms: 10 },
].map(e => ({ ...e, speed_mbps: null, retired: false,
  catalog_group: e.endpoint === 4 ? 3 : e.endpoint <= 3 ? 1 : 2, local: e.endpoint === 4 }));

function pool(strategy, ids, collapsed, unplugged) {
  // Stable sort keeps ties in wire order, including across page boundaries.
  const members = ids.map(id => endpoints[id - 1]);
  const ranked = members.filter(e => !unplugged.includes(e.endpoint));
  if (strategy === 'latency') ranked.sort((a, b) => (a.delay_ms || Infinity) - (b.delay_ms || Infinity));
  return {
    strategy, collapsed, endpoint: ranked[0].endpoint, linked: ranked.length,
    members: members.map((e, i) => ({ ...e, order: i + 1, rank: ranked.indexOf(e) + 1 })),
  };
}

function makeBoard(board, kind, path, pin = 0) {
  // Draft 0 edits board 1 with the wire between the first two steps removed.
  const draft = kind === 'draft';
  const steps = path.map((slot, i) => {
    const step = i + 1;
    const exit = step === path.length;
    const node = typeof slot === 'number';
    return {
      step, kind: node ? 'node' : 'pool', role: exit ? 'exit' : draft ? 'pending' : 'relay',
      upstream: draft && step === 2 ? -1 : i, downstream: draft && step === 1 ? -1 : exit ? 0 : step + 1,
      from_device: !draft || i === 0, to_exit: !draft || i > 0, endpoint: node ? slot : slot.endpoint,
      strategy: node ? 'none' : slot.strategy, collapsed: !node && slot.collapsed,
      candidates: node ? 0 : slot.members.length, linked: node ? 0 : slot.linked,
    };
  });
  const last = steps.at(-1);
  const summary = {
    board, kind, selected: board === active_board, pin, editing_board: draft ? 1 : 0,
    complete: !draft, steps: steps.length, pools: steps.filter(s => s.kind === 'pool').length,
    entry_step: 1, exit_step: last.step, exit_kind: last.kind === 'pool' ? 'pool' : 'fixed',
    exit_endpoint: last.endpoint,
  };
  return { summary, steps, path };
}

const relayPath = [1, pool('fastest', [7, 5, 4, 3], false, [5]), 6];
const boards = [
  makeBoard(0, 'draft', relayPath),
  makeBoard(1, 'saved', relayPath, 1),
  makeBoard(2, 'saved', [1, pool('latency', [3, 5, 7, 2], true, [5])], 2),
  ...endpoints.map(e => makeBoard(e.endpoint + 2, 'single', [e.endpoint])),
];

// Backups store the entire chain, including unplugged candidates, not just the winners.
const history = new Map([
  [1, [{
    history_id: 'a'.repeat(32), saved_at_ms: '1735689600000', action: 'edit',
    relays: [{ kind: 'node', endpoint: 2 }], exit: { kind: 'fixed', endpoint: 6 },
  }]],
  [2, [{
    history_id: 'b'.repeat(32), saved_at_ms: '1735776000000', action: 'rollback',
    relays: [{ kind: 'node', endpoint: 4 }],
    exit: { kind: 'pool', strategy: 'latency', members: [3, 5, 7, 2], unplugged: [5, 2], collapsed: false },
  }]],
]);

function storedSlot(slot, exit) {
  if (typeof slot === 'number') return { kind: exit ? 'fixed' : 'node', endpoint: slot };
  return {
    kind: 'pool', strategy: slot.strategy, collapsed: slot.collapsed,
    members: slot.members.map(m => m.endpoint),
    unplugged: slot.members.filter(m => !m.rank).map(m => m.endpoint),
  };
}

function resolveRoute(relays, exit) {
  checkPlan({ relays, exit });
  const steps = [...relays, exit].map((slot, i) => {
    const members = slot.members ?? [];
    if ((members.length ? members : [slot.endpoint]).some(id => !endpoints[id - 1])) throw problem('not_found');
    const unplugged = members.filter(id => slot.unplugged?.includes(id));
    const collapsed = slot.collapsed ?? false;
    const endpoint = slot.endpoint ?? pool(slot.strategy, members, collapsed, unplugged).endpoint;
    return {
      step: i + 1, role: i < relays.length ? 'relay' : 'exit', kind: members.length ? 'pool' : 'node',
      endpoint, strategy: slot.strategy ?? 'none', collapsed, members, unplugged,
    };
  });
  return { exit_kind: exit.kind, exit_endpoint: steps.at(-1).endpoint,
    resolved_path: steps.map(s => s.endpoint), steps };
}

function historyRoute(record) {
  try {
    return resolveRoute(record.relays, record.exit);
  } catch (error) {
    if (error.reason === 'not_found' || error.reason === 'invalid_arguments') return null;
    throw error;
  }
}

function editRoute(args, rollback) {
  const target = boards.find(b => b.summary.board === args.board && b.summary.kind === 'saved');
  if (!target) throw problem('not_found');
  const original = target.path.map((slot, i) => storedSlot(slot, i + 1 === target.path.length));
  const last = original.pop();
  const before = resolveRoute(original, last);
  let keep, after;
  if (rollback) {
    const record = history.get(args.board)?.find(item => item.history_id === args.history_id);
    if (!record) throw problem('not_found');
    after = historyRoute(record);
    if (!after) throw problem('unavailable');
    keep = isDeepStrictEqual(last, record.exit);
  } else {
    keep = !args.exit || args.exit.kind === 'keep';
    after = resolveRoute(args.relays, keep ? last : args.exit);
  }
  if (isDeepStrictEqual(before, after)) throw problem('no_change');
  const effect = rollback ? { effect: 'restore_in_place', history_id: args.history_id } : { effect: 'update_in_place' };
  return { ...effect, board: args.board, exit_policy: keep ? 'keep' : 'replace', before, ...after };
}

const statusEffects = new Map([
  ['get_wire_plan_status', 'create_and_select'],
  ['get_wire_edit_status', 'update_in_place'],
  ['get_wire_rollback_status', 'restore_in_place'],
]);

// Creation, editing and rollback share one review slot. No desktop approval in the simulator.
export function planDemo() {
  let pending, deadline;
  return (tool, args) => {
    if (pending && performance.now() >= deadline) pending.state = 'expired';
    if (statusEffects.has(tool)) {
      if (!pending || pending.ticket !== args.ticket || pending.effect !== statusEffects.get(tool))
        throw problem('not_found');
      return pending;
    }
    if (args.revision !== revision) throw problem('stale');
    const rollback = tool === 'preview_wire_rollback' || tool === 'propose_wire_rollback';
    const edit = rollback || tool === 'preview_wire_edit' || tool === 'propose_wire_edit';
    const preview = {
      view: 'home_preview', metrics: 'simulated', revision, previous_board: active_board,
      ...(edit ? editRoute(args, rollback) : { effect: 'create_and_select', ...resolveRoute(args.relays, args.exit) }),
    };
    if (tool === 'preview_wire_plan' || tool === 'preview_wire_edit' || tool === 'preview_wire_rollback') return preview;
    if (tool !== 'propose_wire_plan' && tool !== 'propose_wire_edit' && tool !== 'propose_wire_rollback')
      throw problem('forbidden');
    if (edit && boards.some(b => b.summary.kind === 'draft' && b.summary.editing_board === args.board))
      throw problem('editing');
    if (pending?.state === 'pending') throw problem('busy');
    deadline = performance.now() + 120_000;
    pending = { ...preview, ticket: randomBytes(16).toString('hex'), state: 'pending' };
    return pending;
  };
}

export function boardDemo(tool, args = {}) {
  if ((tool !== 'list_wire_boards' || args.revision !== undefined) && args.revision !== revision)
    throw problem('stale');
  const { offset = 0, limit = 25, board, step } = args;
  if (!Number.isSafeInteger(offset) || offset < 0 || offset > 1_000_000 ||
      !Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw problem('invalid_arguments');
  const page = rows => ({
    revision, view: 'home_preview', metrics: 'simulated', total: rows.length, offset,
    items: rows.slice(offset, offset + limit).map(row => ({ ...row })),
  });
  if (tool === 'list_wire_boards') {
    return { ...page(boards.map(b => b.summary)), active_board, draft_open: true, endpoints: endpoints.length };
  }
  if (tool === 'list_wire_endpoints') return page(endpoints);
  const data = boards.find(b => b.summary.board === board);
  if (!data) throw problem('not_found');
  const { summary, steps, path } = data;
  if (tool === 'list_wire_history') {
    if (summary.kind !== 'saved') throw problem('not_found');
    const items = (history.get(board) ?? []).map(record => {
      const { history_id, saved_at_ms, action, exit } = record;
      const route = historyRoute(record);
      return { history_id, saved_at_ms, action, available: !!route,
        resolved_path: route?.resolved_path ?? [], exit_kind: exit.kind };
    });
    return { revision, view: 'home_preview', metrics: 'simulated', board, items };
  }
  if (tool === 'get_wire_board') {
    const result = page(steps);
    return {
      ...result, summary: { ...summary }, issues: summary.complete ? [] : ['disconnected'],
      resolved_path: summary.complete ? result.items.map(s => s.endpoint) : [],
    };
  }
  if (tool !== 'list_wire_candidates') throw problem('forbidden');
  const slot = steps.find(s => s.step === step);
  if (slot?.kind !== 'pool') throw problem('not_found');
  const rows = path[step - 1].members.map(member => ({
    ...member, linked: member.rank !== 0, selected: member.rank === 1,
    in_path: member.rank === 1 && summary.complete,
  }));
  return { ...page(rows), board, step, strategy: slot.strategy, winner: slot.endpoint, downstream: slot.downstream };
}
