import assert from 'node:assert/strict';
import { test } from 'node:test';
import { launch, options } from './plan-client.mjs';

const submit = 'propose_wire_plan';
const preview = 'preview_wire_plan';
const status = 'get_wire_plan_status';
const fixed = {
  relays: [
    { kind: 'node', endpoint: 5 },
    { kind: 'pool', strategy: 'latency', members: [3, 1, 2], unplugged: [2], collapsed: true },
  ],
  exit: { kind: 'fixed', endpoint: 4 },
};
const adaptive = {
  relays: [fixed.relays[1]],
  exit: { kind: 'pool', strategy: 'fastest', members: [4, 6, 8, 9], unplugged: [9, 6] },
};

const editPreview = 'preview_wire_edit';
const editPropose = 'propose_wire_edit';
const editStatus = 'get_wire_edit_status';
const newRelays = [
  { kind: 'pool', members: [3, 1, 2], strategy: 'latency', unplugged: [1] },
  { kind: 'node', endpoint: 5 },
];

test('an approved in-place edit keeps the fixed exit, pool layout and route identity', options, async t => {
  const { command, file, read, call, revision } = await launch(t, false, true);
  const before = file();
  const args = { revision, board: 1, relays: newRelays };
  const dry = await read(editPreview, args);
  assert.equal(dry.effect, 'update_in_place');
  assert.equal(dry.exit_policy, 'keep');
  assert.equal(dry.exit_kind, 'fixed');
  assert.deepEqual(dry.before.resolved_path, [5, 1, 4]);
  assert.deepEqual(dry.resolved_path, [2, 5, 4]);
  assert.deepEqual(dry.before.steps.at(-1), dry.steps.at(-1));
  assert.equal(await command('prepare'), 'no');
  const { ticket, state, ...proposed } = await read(editPropose, { ...args, exit: { kind: 'keep' } });
  assert.equal(state, 'pending');
  assert.deepEqual(proposed, dry);
  await read(status, { ticket }, 'not_found');
  await read(submit, { revision, ...fixed }, 'busy');
  assert.equal((await call('apply_wire_edit', { ticket })).error.code, -32602);
  assert.equal(await command('prepare'), 'ok');
  assert.equal(await command('confirm'), 'no');
  assert.equal(await command('shown'), 'ok');
  assert.equal((await read(editStatus, { ticket })).state, 'previewed');
  assert.equal(file(), before);
  assert.equal(await command('confirm'), 'ok');
  assert.equal((await read(editStatus, { ticket })).state, 'applied');
  const after = file();
  assert.match(after, /active_group=g1\n/);
  assert.match(after, /groups=g1,g2,g3\n/);
  assert.match(after, /group\.g1\.path=hk-01,kr-seoul-01,us-la-01/);
  assert.match(after, /group\.g1\.positions=.*hk-01:0\.5:0\.6.*us-la-01:0\.85:0\.2/);
  assert.equal(await command('confirm'), 'no');
  assert.equal(file(), after);
  await read(editPropose, args, 'stale');
  const next = await read('list_wire_boards');
  assert.equal(next.active_board, 1);
  assert.equal(next.items[1].pin, 1);
  assert.equal(next.items[0].kind, 'draft');
  assert.equal(next.items.filter(b => b.kind === 'saved').length, 3);
  const query = { revision: next.revision, board: 1 };
  assert.deepEqual((await read('get_wire_board', query)).resolved_path, dry.resolved_path);
  await read(editPropose, { ...args, ...query }, 'no_change');
});

test('editing an inactive route preserves the selected route and the entire adaptive exit', options, async t => {
  const { command, file, read, revision } = await launch(t, false, true);
  const args = { revision, board: 2, relays: [{ kind: 'node', endpoint: 7 }] };
  const result = await read(editPropose, args);
  assert.equal(result.previous_board, 1);
  assert.equal(result.exit_kind, 'pool');
  assert.deepEqual(result.steps.at(-1), result.before.steps.at(-1));
  assert.deepEqual(result.steps.at(-1).unplugged, [9]);
  assert.equal(await command('prepare'), 'ok');
  assert.equal(await command('shown'), 'ok');
  assert.equal(await command('confirm'), 'ok');
  const list = await read('list_wire_boards');
  assert.equal(list.active_board, 1);
  assert.equal(list.items[2].pin, 2);
  assert.equal(list.items[2].selected, false);
  const board = await read('get_wire_board', { board: 2, revision: list.revision });
  assert.deepEqual(board.resolved_path, result.resolved_path);
  assert.match(file(), /group\.g2\.pool\.1\.unplugged=au-syd-01/);
});

test('explicit exit replacement while a native single is selected never switches the home choice', options, async t => {
  const { command, read } = await launch(t, false, true);
  assert.equal(await command('native_selection'), 'ok');
  const { active_board, revision } = await read('list_wire_boards');
  const result = await read(editPropose, { revision, board: 1, ...adaptive });
  assert.equal(result.exit_policy, 'replace');
  assert.equal(result.exit_kind, 'pool');
  assert.equal(result.before.exit_kind, 'fixed');
  assert.equal(await command('prepare'), 'ok');
  assert.equal(await command('shown'), 'ok');
  assert.equal(await command('confirm'), 'ok');
  const next = await read('list_wire_boards');
  assert.equal(next.active_board, active_board);
  assert.equal(next.items[1].exit_kind, 'pool');
  assert.equal(next.items[1].pools, 2);
});

test('desktop rejects conflicts with a retained exit and a manual editor on the target', options, async t => {
  const { command, file, read, revision } = await launch(t, false, true);
  const before = file();
  const args = { revision, board: 1, relays: [] };
  await read(editPreview, { ...args, board: 4 }, 'not_found');
  for (const [board, id] of [[1, 4], [2, 9], [2, 6]])
    await read(editPropose, { revision, board, relays: [{ kind: 'node', endpoint: id }] }, 'invalid_arguments');
  await command('manual_target');
  const fresh = await read('list_wire_boards');
  const next = { ...args, revision: fresh.revision };
  assert.deepEqual((await read(editPreview, next)).resolved_path, [4]);
  await read(editPropose, next, 'editing');
  assert.equal(await command('prepare'), 'no');
  assert.equal(file(), before);
});

test('the creation grant alone cannot authorize an edit', options, async t => {
  const { read, revision, command } = await launch(t);
  const args = { revision, board: 1, relays: [{ kind: 'node', endpoint: 1 }] };
  await read(editPreview, args);
  await read(editPropose, args, 'forbidden');
  await read(editStatus, { ticket: 'a'.repeat(32) }, 'forbidden');
  assert.equal(await command('prepare'), 'no');
});

for (const [event, state] of [['swap_aliases', 'stale'], ['expire', 'expired'], ['disk_change', 'stale'],
  ['decline', 'declined'], ['edit_private', 'stale'], ['manual_target', 'stale']]) {
  test('edit leaves the current file untouched after ' + event, options, async t => {
    const { command, file, read, revision } = await launch(t, false, true);
    const board = event === 'swap_aliases' ? 2 : 1;
    const { ticket } = await read(editPropose, { revision, board, relays: [] });
    assert.equal(await command('prepare'), 'ok');
    assert.equal(await command('shown'), 'ok');
    assert.equal(await command(event), 'ok');
    const before = file();
    assert.equal(await command('confirm'), 'no');
    assert.equal((await read(editStatus, { ticket })).state, state);
    assert.equal(file(), before);
  });
}

test('no save before rendering and explicit local approval; fixed exit persists exactly once', options, async t => {
  const { command, file, read, call, revision } = await launch(t);
  const original = file();
  const plan = { revision, ...fixed };
  const dry = await read(preview, plan);
  assert.equal(dry.effect, 'create_and_select');
  assert.deepEqual(dry.resolved_path, [5, 1, 4]);
  assert.equal(dry.exit_kind, 'fixed');
  assert.equal(dry.previous_board, 1);
  assert.equal(await command('prepare'), 'no');
  const { ticket, state, ...proposed } = await read(submit, plan);
  assert.equal(state, 'pending');
  assert.deepEqual(proposed, dry);
  for (const tool of ['approve_wire_plan', 'apply_wire_plan', 'confirm', 'decline_plan']) {
    assert.equal((await call(tool, { ticket })).error.code, -32602);
  }
  await read(submit, { revision, ...adaptive }, 'busy');
  assert.equal(await command('prepare'), 'ok');
  assert.equal(await command('confirm'), 'no');
  assert.equal((await read(status, { ticket })).state, 'pending');
  assert.equal(await command('shown'), 'ok');
  assert.equal((await read(status, { ticket })).state, 'previewed');
  assert.equal(file(), original);
  assert.equal(await command('confirm'), 'ok');
  assert.equal((await read(status, { ticket })).state, 'applied');
  const saved = file();
  assert.notEqual(saved, original);
  assert.match(saved, /pool\.1=latency,collapsed,sg-01,jp-tokyo-01,hk-01/);
  assert.match(saved, /pool\.1\.unplugged=hk-01/);
  assert.ok(!saved.includes('SECRET-'));
  assert.equal(await command('confirm'), 'no');
  assert.equal(file(), saved);
  await read(submit, plan, 'stale');
  const list = await read('list_wire_boards');
  assert.equal(list.active_board, 2);
  assert.equal(list.items.filter(b => b.kind === 'saved').length, 2);
  assert.equal(list.items.filter(b => b.pin).length, 0);
  assert.equal(list.items[0].kind, 'draft');
  assert.equal(list.items[0].complete, false);
  const board = await read('get_wire_board', { revision: list.revision, board: 2 });
  assert.deepEqual(board.resolved_path, dry.resolved_path);
  assert.equal(board.summary.exit_kind, 'fixed');
  assert.equal(board.items[1].collapsed, true);
});

test('two pools including an adaptive exit round-trip through the native editor and isolated INI', options, async t => {
  const { command, read, revision } = await launch(t);
  const proposal = await read(submit, { revision, ...adaptive });
  assert.equal(proposal.exit_kind, 'pool');
  assert.deepEqual(proposal.steps[1].unplugged, [6, 9]);
  assert.equal(await command('prepare'), 'ok');
  assert.equal(await command('shown'), 'ok');
  assert.equal(await command('confirm'), 'ok');
  const list = await read('list_wire_boards');
  const args = { board: list.active_board, revision: list.revision };
  const board = await read('get_wire_board', args);
  assert.equal(board.summary.exit_kind, 'pool');
  assert.deepEqual(board.resolved_path, proposal.resolved_path);
  for (const step of proposal.steps) {
    const pool = await read('list_wire_candidates', { ...args, step: step.step });
    assert.equal(pool.winner, step.endpoint);
    assert.deepEqual(pool.items.map(i => i.endpoint), step.members);
    assert.deepEqual(pool.items.filter(i => !i.linked).map(i => i.endpoint), step.unplugged);
    assert.equal(pool.strategy, step.strategy);
  }
});

test('the host independently enforces the drafts grant; old or missing references cannot create a draft', options, async t => {
  const { command, read, revision, file } = await launch(t, true);
  const before = file();
  const plan = { revision, ...fixed };
  await read(preview, plan);
  await read(preview, { ...plan, revision: '0' }, 'stale');
  await read(preview, { ...plan, exit: { kind: 'fixed', endpoint: 10000 } }, 'not_found');
  await read(submit, plan, 'forbidden');
  await read(status, { ticket: 'a'.repeat(32) }, 'forbidden');
  assert.equal(await command('prepare'), 'no');
  assert.equal(file(), before);
});

for (const [event, expected] of [['decline', 'declined'], ['expire', 'expired'], ['edit_graph', 'stale'],
  ['edit_private', 'stale'], ['disk_change', 'stale']]) {
  test('local ' + event + ' invalidates the displayed plan without applying it', options, async t => {
    const { command, file, read, revision } = await launch(t);
    const { ticket } = await read(submit, { revision, ...fixed });
    assert.equal(await command('prepare'), 'ok');
    assert.equal(await command('shown'), 'ok');
    assert.equal(await command(event), 'ok');
    const before = file();
    assert.equal(await command('confirm'), 'no');
    assert.equal((await read(status, { ticket })).state, expected);
    assert.equal(file(), before);
    if (event === 'decline') {
      const newer = await read(submit, { revision, ...adaptive });
      assert.notEqual(newer.ticket, ticket);
      assert.equal(await command('confirm'), 'no');
      assert.equal((await read(status, { ticket: newer.ticket })).state, 'pending');
      assert.equal(file(), before);
    }
  });
}
