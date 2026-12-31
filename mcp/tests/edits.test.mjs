import assert from 'node:assert/strict';
import test from 'node:test';
import { createCatalog } from '../catalog.mjs';
import { demoBackend } from '../demo.mjs';
import { client } from './client.mjs';

const preview = 'preview_wire_edit';
const propose = 'propose_wire_edit';
const status = 'get_wire_edit_status';
const create = 'propose_wire_plan';
const planStatus = 'get_wire_plan_status';
const demo = (...grants) => createCatalog(demoBackend(), new Set(grants));
const node = endpoint => ({ kind: 'node', endpoint });
const fixed = endpoint => ({ kind: 'fixed', endpoint });
const pool = (members, options) => ({ kind: 'pool', strategy: 'fastest', members, ...options });
const edit = (board, relays, exit) => ({
  revision: '7', board, relays, ...(exit === undefined ? {} : { exit }),
});
const keep = { kind: 'keep' };
const originalRelay = pool([7, 5, 4, 3], { unplugged: [5], collapsed: false });
const originalExit = pool([3, 5, 7, 2], { strategy: 'latency', unplugged: [5], collapsed: true });

function data(reply) {
  assert.ok(!reply.isError, reply.content[0].text);
  assert.deepEqual(JSON.parse(reply.content[0].text), reply.structuredContent);
  return reply.structuredContent;
}

async function fails(catalog, name, args, reason = 'invalid_arguments') {
  const reply = await catalog.call(name, args);
  assert.equal(reply.isError, true);
  assert.equal(reply.content[0].text, reason);
  assert.equal(reply.structuredContent, undefined);
}

test('edit proposals and their status need topology and edits, independently of drafts', async () => {
  for (const grants of [[], ['edits'], ['drafts', 'edits'], ['topology'], ['topology', 'drafts'],
    ['topology', 'edits'], ['topology', 'edits', 'drafts']]) {
    const catalog = demo(...grants);
    for (const name of [preview, propose, status, create, planStatus]) {
      const required = [create, planStatus].includes(name) ? 'drafts' : 'edits';
      const allowed = grants.includes('topology') && (name === preview || grants.includes(required));
      const spec = catalog.list().find(t => t.name === name);
      if (allowed) assert.equal(spec.annotations.readOnlyHint, ![create, propose].includes(name));
      else {
        assert.equal(spec, undefined);
        await assert.rejects(catalog.call(name, {}), { code: -32602 });
      }
    }
  }
});

test('stdio keeps the full exit pool when inserting a relay pool and cannot self-approve', async t => {
  const call = client(t, ['--demo', '--allow=topology,edits']);
  const read = async (name, args) => data((await call(name, args)).result);
  const snapshot = async () => [
    await read('list_wire_boards'),
    await read('get_wire_board', { revision: '7', board: 0 }),
    await read('get_wire_board', { revision: '7', board: 2 }),
    await read('list_wire_candidates', { revision: '7', board: 2, step: 2 }),
  ];
  const initial = await snapshot();
  const request = edit(2, [node(1), pool([6, 4])]);
  const view = await read(preview, request);
  const first = { ...node(1), step: 1, role: 'relay', strategy: 'none', members: [], unplugged: [], collapsed: false };
  const last = { ...originalExit, step: 2, role: 'exit', endpoint: 7 };
  assert.deepEqual(view, {
    source: 'demo', view: 'home_preview', metrics: 'simulated', revision: '7',
    effect: 'update_in_place', previous_board: 1, board: 2, exit_policy: 'keep',
    before: { resolved_path: [1, 7], steps: [first, last], exit_kind: 'pool', exit_endpoint: 7 },
    resolved_path: [1, 6, 7], exit_kind: 'pool', exit_endpoint: 7,
    steps: [first, { ...pool([6, 4]), step: 2, role: 'relay', endpoint: 6, unplugged: [], collapsed: false },
      { ...last, step: 3 }],
  });
  assert.deepEqual(await read(preview, { ...request, exit: keep }), view);
  const pending = await read(propose, request);
  const { ticket } = pending;
  assert.match(ticket, /^[0-9a-f]{32}$/);
  assert.deepEqual(pending, { ...view, ticket, state: 'pending' });
  for (const name of ['approve_wire_edit', 'confirm_wire_edit', 'apply_wire_edit', 'delete_wire_board'])
    assert.equal((await call(name, { ticket })).error.code, -32602);
  assert.equal((await call(status, { ticket, approve: true })).result.content[0].text, 'invalid_arguments');
  assert.deepEqual(await read(status, { ticket }), pending);
  assert.deepEqual(await snapshot(), initial);
});

test('keeping a fixed exit and explicitly replacing either exit produce distinct previews', async () => {
  const catalog = demo('topology');
  const read = async args => data(await catalog.call(preview, args));
  const kept = await read(edit(1, []));
  assert.deepEqual(kept.before.resolved_path, [1, 7, 6]);
  assert.deepEqual(kept.before.steps[1], { ...originalRelay, step: 2, role: 'relay', endpoint: 7 });
  assert.equal(kept.exit_policy, 'keep');
  assert.equal(kept.exit_kind, 'fixed');
  assert.deepEqual(kept.resolved_path, [6]);
  assert.deepEqual(kept.steps, [{ ...kept.before.steps[2], step: 1 }]);
  assert.deepEqual(await read(edit(1, [], keep)), kept);
  // Replacing the exit frees even its previously unplugged members for reuse.
  const toFixed = await read(edit(2, [node(5)], fixed(6)));
  assert.equal(toFixed.exit_policy, 'replace');
  assert.equal(toFixed.exit_kind, 'fixed');
  assert.deepEqual(toFixed.resolved_path, [5, 6]);
  const toPool = await read(edit(1, [node(6)], pool([3, 4, 5], { unplugged: [5] })));
  assert.equal(toPool.exit_policy, 'replace');
  assert.equal(toPool.exit_kind, 'pool');
  assert.deepEqual(toPool.resolved_path, [6, 3]);
});

test('structural changes to non-winners count even when the selected path stays the same', async () => {
  const catalog = demo('topology', 'edits');
  const request = edit(1, [node(1), { ...originalRelay, members: [7, 5, 2, 3] }]);
  const view = data(await catalog.call(preview, request));
  assert.deepEqual(view.resolved_path, view.before.resolved_path);
  assert.deepEqual(view.before.steps[1].members, [7, 5, 4, 3]);
  assert.deepEqual(view.steps[1].members, [7, 5, 2, 3]);
  // Board 1 is also open in a manual draft. A demo proposal cannot overwrite it.
  const draft = { revision: '7', board: 0 };
  const before = data(await catalog.call('get_wire_board', draft));
  assert.equal(before.summary.editing_board, 1);
  await fails(catalog, propose, request, 'editing');
  assert.deepEqual(data(await catalog.call('get_wire_board', draft)), before);
});

test('only saved boards at the current revision can be edited, with no reuse or no-op proposals', async () => {
  const catalog = demo('topology', 'edits');
  for (const name of [preview, propose]) {
    for (const args of [
      {}, { board: 1, relays: [] }, { revision: '7', board: 1 }, { revision: '7', relays: [] },
      edit(0, []), edit(-1, []), edit('1', []), edit(1, [], null), edit(1, [], node(2)),
      { ...edit(1, []), apply: true }, edit(1, [], { ...keep, endpoint: 6 }),
      edit(1, [keep]), edit(1, [node(6)]), edit(2, [node(7)], keep), edit(2, [node(5)]),
      edit(2, [pool([4, 5], { unplugged: [5] })], keep),
      edit(1, [node(3)], pool([3, 4])), edit(1, [], pool([1], { unplugged: [1] })),
    ]) await fails(catalog, name, args);
    for (const board of [3, 999]) await fails(catalog, name, edit(board, []), 'not_found');
    await fails(catalog, name, edit(1, [node(8)]), 'not_found');
    await fails(catalog, name, { ...edit(1, []), revision: '8' }, 'stale');
    for (const args of [edit(1, [node(1), originalRelay]), edit(1, [node(1), originalRelay], fixed(6)),
      edit(2, [node(1)], keep), edit(2, [node(1)], originalExit)]) await fails(catalog, name, args, 'no_change');
  }
});

test('create and edit share one expiring slot but their tickets cannot be queried interchangeably', async t => {
  let now = 100;
  t.mock.method(performance, 'now', () => now);
  const catalog = demo('topology', 'edits', 'drafts');
  const request = edit(2, [node(6)]);
  const plan = { revision: '7', relays: [], exit: fixed(3) };
  const pending = data(await catalog.call(propose, request));
  const query = { ticket: pending.ticket };
  await fails(catalog, planStatus, query, 'not_found');
  await fails(demo('topology', 'edits'), status, query, 'not_found');
  await fails(catalog, status, { ...query, board: 1 });
  now += 119_999;
  await fails(catalog, create, plan, 'busy');
  assert.deepEqual(data(await catalog.call(status, query)), pending);
  now += 1;
  assert.deepEqual(data(await catalog.call(status, query)), { ...pending, state: 'expired' });
  const created = data(await catalog.call(create, plan));
  assert.notEqual(created.ticket, pending.ticket);
  const other = { ticket: created.ticket };
  await fails(catalog, status, other, 'not_found');
  await fails(catalog, propose, request, 'busy');
  assert.deepEqual(data(await catalog.call(planStatus, other)), created);
});
