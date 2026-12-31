import assert from 'node:assert/strict';
import test from 'node:test';
import { createCatalog, isProposal } from '../catalog.mjs';
import { demoBackend } from '../demo.mjs';
import { client } from './client.mjs';

const list = 'list_wire_history';
const preview = 'preview_wire_rollback';
const propose = 'propose_wire_rollback';
const status = 'get_wire_rollback_status';
const permissions = ['topology', 'history', 'edits', 'drafts'];
const demo = () => createCatalog(demoBackend(), new Set(permissions));
const query = board => ({ revision: '7', board });
const first = { ...query(1), history_id: 'a'.repeat(32) };
const second = { ...query(2), history_id: 'b'.repeat(32) };

function data(reply) {
  assert.ok(!reply.isError, reply.content[0].text);
  assert.deepEqual(JSON.parse(reply.content[0].text), reply.structuredContent);
  return reply.structuredContent;
}

async function fails(catalog, name, args, reason = 'invalid_arguments') {
  assert.deepEqual(await catalog.call(name, args), {
    isError: true, content: [{ type: 'text', text: reason }],
  });
}

test('history requires topology, and rollback proposals and status also require edits', async () => {
  for (let mask = 0; mask < 16; mask++) {
    const grants = new Set(permissions.filter((_, i) => mask & (1 << i)));
    const catalog = createCatalog(demoBackend(), grants);
    for (const name of [list, preview, propose, status]) {
      const allowed = grants.has('topology') && grants.has('history') &&
        ([list, preview].includes(name) || grants.has('edits'));
      const spec = catalog.list().find(tool => tool.name === name);
      if (!allowed) {
        assert.equal(spec, undefined);
        await assert.rejects(catalog.call(name, {}), { code: -32602 });
      } else {
        assert.equal(spec.annotations.readOnlyHint, name !== propose);
        assert.equal(spec.annotations.idempotentHint, name !== propose);
        assert.equal(isProposal(name), name === propose);
      }
    }
  }
});

test('history and rollback accept exact, revision-bound references to one saved board only', async () => {
  const catalog = demo();
  for (const args of [{}, { board: 2 }, { revision: '7' }, query(0), query('2'), second,
    { ...query(2), offset: 0 }, { ...query(2), limit: 1 }]) await fails(catalog, list, args);
  for (const name of [preview, propose]) {
    for (const args of [query(2), { ...second, board: 0 }, { ...second, relays: [] },
      { ...second, exit: { kind: 'keep' } }, { ...second, approve: true }]) await fails(catalog, name, args);
    for (const history_id of [null, 'B'.repeat(32), 'b'.repeat(31), 'b'.repeat(33), 'z'.repeat(32)])
      await fails(catalog, name, { ...second, history_id });
    for (const history_id of [first.history_id, 'c'.repeat(32)])
      await fails(catalog, name, { ...second, history_id }, 'not_found');
  }
  for (const name of [list, preview, propose]) {
    const args = name === list ? query(2) : second;
    await fails(catalog, name, { ...args, revision: '6' }, 'stale');
    for (const board of [3, 99]) await fails(catalog, name, { ...args, board }, 'not_found');
  }
  await fails(catalog, status, { ticket: first.history_id, board: 1 });
  await fails(catalog, status, second);
});

test('a manual draft allows comparison but blocks rollback, even when the fixed exit is kept', async () => {
  const catalog = demo();
  const read = async (name, args) => data(await catalog.call(name, args));
  const draft = await read('get_wire_board', query(0));
  assert.equal(draft.summary.editing_board, 1);
  const record = (await read(list, query(1))).items[0];
  assert.deepEqual(record, { history_id: first.history_id, saved_at_ms: '1735689600000',
    action: 'edit', available: true, resolved_path: [2, 6], exit_kind: 'fixed' });
  const view = await read(preview, first);
  assert.equal(view.exit_policy, 'keep');
  assert.deepEqual(view.before.resolved_path, [1, 7, 6]);
  assert.deepEqual(view.resolved_path, record.resolved_path);
  await fails(catalog, propose, first, 'editing');
  assert.deepEqual(await read('get_wire_board', query(0)), draft);
  assert.equal((await read(propose, second)).state, 'pending');
});

test('stdio compares full exit pools, never approves, and leaves history and boards untouched', async t => {
  const call = client(t, ['--demo', '--allow=topology,history,edits']);
  const read = async (name, args) => data((await call(name, args)).result);
  const snapshot = async () => [
    await read(list, query(2)), await read('list_wire_boards'), await read('get_wire_board', query(2)),
    await read('list_wire_candidates', { ...query(2), step: 2 }),
  ];
  const before = await snapshot();
  const base = { source: 'demo', view: 'home_preview', metrics: 'simulated', ...query(2) };
  const record = { history_id: second.history_id, saved_at_ms: '1735776000000',
    action: 'rollback', available: true, resolved_path: [4, 7], exit_kind: 'pool' };
  assert.deepEqual(before[0], { ...base, items: [record] });
  const node = { step: 1, role: 'relay', kind: 'node', endpoint: 1, strategy: 'none',
    collapsed: false, members: [], unplugged: [] };
  const pool = { step: 2, role: 'exit', kind: 'pool', endpoint: 7, strategy: 'latency',
    collapsed: true, members: [3, 5, 7, 2], unplugged: [5] };
  const view = await read(preview, second);
  assert.deepEqual(view, {
    ...base, history_id: second.history_id, effect: 'restore_in_place', previous_board: 1, exit_policy: 'replace',
    before: { resolved_path: [1, 7], steps: [node, pool], exit_kind: 'pool', exit_endpoint: 7 },
    resolved_path: record.resolved_path, exit_kind: 'pool', exit_endpoint: 7,
    steps: [{ ...node, endpoint: 4 }, { ...pool, collapsed: false, unplugged: [5, 2] }],
  });
  const pending = await read(propose, second);
  const { ticket } = pending;
  assert.match(ticket, /^[0-9a-f]{32}$/);
  assert.deepEqual(pending, { ...view, ticket, state: 'pending' });
  for (const name of ['approve_wire_rollback', 'apply_wire_rollback', 'delete_wire_history'])
    assert.equal((await call(name, { ticket })).error.code, -32602);
  assert.deepEqual(await read(status, { ticket }), pending);
  assert.deepEqual(await snapshot(), before);
});

test('all three wire operations share one two-minute review slot with typed, session-bound tickets', async t => {
  let now = 100;
  t.mock.method(performance, 'now', () => now);
  const catalog = demo();
  const read = async (name, args) => data(await catalog.call(name, args));
  const pending = await read(propose, second);
  const key = { ticket: pending.ticket };
  await fails(demo(), status, key, 'not_found');
  const plan = { revision: '7', relays: [], exit: { kind: 'fixed', endpoint: 2 } };
  const edit = { ...query(2), relays: [] };
  now += 119_999;
  await fails(catalog, propose, second, 'busy');
  await fails(catalog, 'propose_wire_plan', plan, 'busy');
  await fails(catalog, 'propose_wire_edit', edit, 'busy');
  for (const name of ['get_wire_plan_status', 'get_wire_edit_status']) await fails(catalog, name, key, 'not_found');
  assert.deepEqual(await read(status, key), pending);
  ++now;
  assert.deepEqual(await read(status, key), { ...pending, state: 'expired' });
  for (const [name, args] of [['propose_wire_plan', plan], ['propose_wire_edit', edit]]) {
    const { ticket } = await read(name, args);
    await fails(catalog, status, { ticket }, 'not_found');
    await fails(catalog, propose, second, 'busy');
    now += 120_000;
  }
  await fails(catalog, status, key, 'not_found');
});

test('desktop history is bounded and redacted, and malformed or misbound replies fail closed', async () => {
  const sample = data(await demo().call(list, query(2)));
  const item = { ...sample.items[0], available: false, resolved_path: [] };
  const backend = { call: () => ({ ...sample, items: [{ ...item, name: 'private', path: 'private' }] }) };
  const catalog = createCatalog(backend, new Set(permissions));
  assert.deepEqual(data(await catalog.call(list, query(2))), { ...sample, source: 'desktop', items: [item] });
  for (const items of [Array(21).fill(item), [item, item], [{ ...item, resolved_path: [1] }],
    [{ ...item, available: true }], [{ ...item, saved_at_ms: '-1' }], [{ ...item, action: 'private' }],
    [{ ...item, available: true, resolved_path: Array(33).fill(1) }]]) {
    backend.call = () => ({ ...sample, items });
    await fails(catalog, list, query(2), 'invalid_response');
  }
  const proposal = data(await demo().call(propose, second));
  backend.call = () => proposal;
  await fails(catalog, preview, first, 'invalid_response');
  await fails(catalog, status, { ticket: '0'.repeat(32) }, 'invalid_response');
  for (const reason of ['unavailable', 'no_change']) {
    backend.call = () => { throw { reason }; };
    await fails(catalog, propose, second, reason);
  }
});
