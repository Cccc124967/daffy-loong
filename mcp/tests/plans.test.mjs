import assert from 'node:assert/strict';
import test from 'node:test';
import { createCatalog } from '../catalog.mjs';
import { demoBackend } from '../demo.mjs';
import { client } from './client.mjs';

const preview = 'preview_wire_plan';
const propose = 'propose_wire_plan';
const status = 'get_wire_plan_status';
const demo = (...grants) => createCatalog(demoBackend(), new Set(grants));
const node = endpoint => ({ kind: 'node', endpoint });
const fixed = endpoint => ({ kind: 'fixed', endpoint });
const pool = (members, options) => ({ kind: 'pool', strategy: 'fastest', members, ...options });
const plan = (relays = [], exit = fixed(6)) => ({ revision: '7', relays, exit });
const twoPools = plan([node(1), pool([4, 5, 3], { unplugged: [5], collapsed: true })],
  pool([6, 7, 2], { strategy: 'latency' }));

function data(result) {
  assert.ok(!result.isError, result.content[0].text);
  assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
  return result.structuredContent;
}

async function fails(catalog, name, args, reason = 'invalid_arguments') {
  const reply = await catalog.call(name, args);
  assert.equal(reply.isError, true);
  assert.equal(reply.content[0].text, reason);
  assert.equal(reply.structuredContent, undefined);
}

test('topology permits previews, only topology plus drafts permits proposals and ticket lookup', async () => {
  for (const grants of [[], ['drafts'], ['config', 'updates'], ['topology'], ['topology', 'drafts']]) {
    const catalog = demo(...grants);
    const topology = grants.includes('topology');
    for (const name of [preview, propose, status]) {
      const spec = catalog.list().find(t => t.name === name);
      if (topology && (name === preview || grants.includes('drafts'))) {
        assert.equal(spec.annotations.readOnlyHint, name !== propose);
      } else {
        assert.equal(spec, undefined);
        await assert.rejects(catalog.call(name, {}), { code: -32602 });
      }
    }
  }
  const catalog = demo('topology');
  const single = data(await catalog.call(preview, plan()));
  assert.deepEqual(single.resolved_path, [6]);
  assert.equal(single.exit_kind, 'fixed');
  assert.equal(single.exit_endpoint, 6);
  assert.deepEqual(single.steps, [{ step: 1, kind: 'node', role: 'exit', endpoint: 6,
    strategy: 'none', members: [], unplugged: [], collapsed: false }]);
  assert.ok(!('ticket' in single) && !('state' in single));
});

test('stdio preserves all candidates, resolves ties in member order and cannot approve or apply', async t => {
  const call = client(t, ['--demo', '--allow=topology,drafts']);
  const read = async (name, args) => data((await call(name, args)).result);
  const before = await read('list_wire_boards');
  const view = await read(preview, twoPools);
  assert.deepEqual(view, {
    source: 'demo', view: 'home_preview', metrics: 'simulated', revision: '7',
    effect: 'create_and_select', previous_board: 1, exit_kind: 'pool', exit_endpoint: 7,
    resolved_path: [1, 4, 7],
    steps: [
      { step: 1, kind: 'node', role: 'relay', endpoint: 1, strategy: 'none',
        members: [], unplugged: [], collapsed: false },
      { step: 2, kind: 'pool', role: 'relay', endpoint: 4, strategy: 'fastest',
        members: [4, 5, 3], unplugged: [5], collapsed: true },
      { step: 3, kind: 'pool', role: 'exit', endpoint: 7, strategy: 'latency',
        members: [6, 7, 2], unplugged: [], collapsed: false },
    ],
  });
  const pending = await read(propose, twoPools);
  const { ticket } = pending;
  assert.match(ticket, /^[0-9a-f]{32}$/);
  assert.deepEqual(pending, { ...view, ticket, state: 'pending' });
  for (const name of ['approve_wire_plan', 'confirm_wire_plan', 'apply_wire_plan', 'select_wire_board'])
    assert.equal((await call(name, { ticket })).error.code, -32602);
  assert.equal((await call(status, { ticket, approve: true })).result.content[0].text, 'invalid_arguments');
  assert.deepEqual(await read(status, { ticket }), pending);
  assert.deepEqual(await read('list_wire_boards'), before);
});

test('pools choose by member order or lowest delay, ignoring unplugged endpoints', async () => {
  const catalog = demo('topology');
  const path = async args => data(await catalog.call(preview, args)).resolved_path;
  assert.deepEqual(await path(plan([pool([7, 5, 4, 3])])), [7, 6]);
  assert.deepEqual(await path(plan([pool([7, 5, 3, 4], { unplugged: [7, 5] })])), [3, 6]);
  assert.deepEqual(await path(plan([node(1)], pool([3, 5, 2, 7], { strategy: 'latency', unplugged: [5] }))),
    [1, 2]);
  assert.deepEqual(await path(plan([], pool([7]))), [7]);
});

test('both plan tools reject unsafe fields, broken pools, reuse and excessive plans before resolution', async () => {
  const catalog = demo('topology', 'drafts');
  const ids = (first, n) => Array.from({ length: n }, (_, i) => first + i);
  const large = [pool(ids(1, 128)), pool(ids(129, 128)), pool(ids(257, 128))];
  const invalid = [
    {}, { relays: [], exit: fixed(6) }, { ...plan(), revision: '07' }, { ...plan(), revision: 7 },
    { revision: '7', relays: [] }, { revision: '7', exit: fixed(6) }, { ...plan(), approve: true },
    { ...plan(), board: 1 }, plan([{ ...node(1), server: 'private' }]), plan([fixed(1)]),
    plan([], node(1)), plan([], { ...fixed(6), members: [1] }), plan([{ ...node(1), strategy: 'latency' }]),
    ...[0, -1, 1.5, '1', true, null].map(id => plan([], fixed(id))),
    plan([node(1), node(1)]), plan([node(6)]), plan([pool([1, 1])]), plan([pool([])]),
    plan([pool([1, 2], { unplugged: [1, 2] })]), plan([], pool([1], { unplugged: [1] })),
    plan([pool([1, 2], { unplugged: [3] })]), plan([pool([1, 2], { unplugged: [1, 1] })]),
    plan([pool([1, 2], { unplugged: [1] })], fixed(1)), plan([pool([1, 2])], pool([3, 2])),
    plan([pool([1], { strategy: 'random' })]), plan([pool([1], { collapsed: 1 })]),
    plan([], pool([1], { endpoint: 1 })), plan([], pool([1, '2'])),
    plan(ids(1, 32).map(node), fixed(33)), plan([], pool(ids(1, 129))),
    plan([...large, pool(ids(385, 128))], fixed(513)),
  ];
  for (const name of [preview, propose]) {
    for (const args of invalid) await fails(catalog, name, args);
    await fails(catalog, name, { ...plan(), revision: '8' }, 'stale');
    // These satisfy the size limits but refer to IDs beyond the seven demo endpoints.
    for (const args of [plan([], fixed(8)), plan([pool([1, 8], { unplugged: [8] })]),
      plan(ids(1, 31).map(node), fixed(32)), plan([], pool(ids(1, 128))),
      plan(large, pool(ids(385, 128)))]) await fails(catalog, name, args, 'not_found');
  }
  assert.equal(data(await catalog.call(propose, plan())).state, 'pending');
});

test('pending tickets are session-local and expire after 120 seconds even after a busy retry', async t => {
  let now = 500;
  t.mock.method(performance, 'now', () => now);
  const catalog = demo('topology', 'drafts');
  const first = data(await catalog.call(propose, twoPools));
  const query = { ticket: first.ticket };
  await fails(demo('topology', 'drafts'), status, query, 'not_found');
  await fails(catalog, status, { ticket: 'A'.repeat(32) });
  await fails(catalog, status, { ...query, state: 'submitted' });
  now += 119_999;
  await fails(catalog, propose, plan(), 'busy');
  assert.deepEqual(data(await catalog.call(preview, plan())).resolved_path, [6]);
  assert.deepEqual(data(await catalog.call(status, query)), first);
  now += 1;
  assert.deepEqual(data(await catalog.call(status, query)), { ...first, state: 'expired' });
  const next = data(await catalog.call(propose, plan()));
  assert.notEqual(next.ticket, first.ticket);
  assert.equal(next.state, 'pending');
  assert.deepEqual(next.resolved_path, [6]);
});
