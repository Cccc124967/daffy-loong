import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync, unlinkSync } from 'node:fs';
import { test } from 'node:test';
import { launch, options } from './plan-client.mjs';

const edit = 'propose_wire_edit';
const history = 'list_wire_history';
const preview = 'preview_wire_rollback';
const propose = 'propose_wire_rollback';
const status = 'get_wire_rollback_status';
const launchEdit = t => launch(t, false, true);
const node = endpoint => ({ kind: 'node', endpoint });
const relays = [{ kind: 'pool', members: [3, 1, 2], strategy: 'latency', unplugged: [1] }, node(5)];
const hash = text => createHash('sha256').update(text).digest('hex');
const bytes = host => readFileSync(host.archive, 'utf8');
const decode = host => {
  const raw = bytes(host);
  assert.equal(raw.slice(0, 64), hash(raw.slice(65)));
  assert.doesNotMatch(raw, /SECRET|g[123]"|us-la-01|jp-tokyo-01|hk-01|password|server|name|note/i);
  return JSON.parse(raw.slice(65));
};
// Fixture-only fault injection, always under the verified .build/wire-test-* sandbox.
function inject(host, saved) {
  const body = JSON.stringify(saved);
  writeFileSync(host.archive, hash(body) + '\n' + body);
}
async function review(host) {
  for (const event of ['prepare', 'shown', 'confirm']) assert.equal(await host.command(event), 'ok', event);
}
async function target(host, board = 1) {
  return { revision: (await host.read('list_wire_boards')).revision, board };
}
async function list(host, board = 1) {
  return (await host.read(history, await target(host, board))).items;
}
async function change(host, board = 1, steps = relays) {
  const request = { ...await target(host, board), relays: steps };
  await host.read(edit, request);
  await review(host);
  return { ...await target(host, board), history_id: (await list(host, board))[0].history_id };
}

test('wire rollback persists across hosts, needs explicit review, restores layout and can itself be undone', options, async t => {
  const first = await launchEdit(t);
  const original = first.file();
  assert.deepEqual(await list(first), []);
  assert.ok(!existsSync(first.archive));
  const { history_id } = await change(first);
  const modified = first.file();
  assert.notEqual(modified, original);
  const saved = decode(first);
  assert.equal(saved.pending_after, '');
  assert.equal(saved.records.length, 1);
  assert.equal(saved.records[0].id, history_id);

  // A clean process and a different launch secret, using only the two files copied from this fixture.
  const host = await launchEdit(t);
  writeFileSync(host.ini, modified);
  writeFileSync(host.archive, bytes(first));
  assert.equal(await host.command('refresh'), 'ok');
  const row = (await list(host))[0];
  assert.equal(row.history_id, history_id);
  assert.ok(BigInt(row.saved_at_ms) > 0n);
  assert.equal(row.action, 'edit');
  assert.equal(row.available, true);
  assert.deepEqual(row.resolved_path, [5, 1, 4]);
  const args = { ...await target(host), history_id };
  await host.read(preview, { ...args, board: 2 }, 'not_found');
  await host.read(preview, { ...args, revision: '0' }, 'stale');
  await host.read(preview, { ...args, history_id: '0'.repeat(32) }, 'not_found');
  await host.read(history, { ...await target(host), board: 4 }, 'not_found');
  const view = await host.read(preview, args);
  assert.equal(view.effect, 'restore_in_place');
  assert.equal(view.exit_policy, 'keep');
  assert.deepEqual(view.before.resolved_path, [2, 5, 4]);
  assert.deepEqual(view.resolved_path, row.resolved_path);
  assert.deepEqual(view.steps[1].members, [1, 2, 3]);
  assert.deepEqual(view.steps[1].unplugged, [2]);
  assert.equal(view.steps[1].collapsed, true);
  assert.equal(await host.command('prepare'), 'no');
  const { ticket, state, ...shown } = await host.read(propose, args);
  assert.deepEqual(shown, view);
  assert.equal(state, 'pending');
  await host.read('get_wire_edit_status', { ticket }, 'not_found');
  await host.read('get_wire_plan_status', { ticket }, 'not_found');
  await host.read(edit, { ...await target(host), relays: [] }, 'busy');
  assert.equal(await host.command('prepare'), 'ok');
  assert.equal(await host.command('confirm'), 'no');
  assert.equal(await host.command('shown'), 'ok');
  assert.equal(await host.command('local_click'), 'no');
  assert.equal((await host.read(status, { ticket })).state, 'previewed');
  assert.equal(host.file(), modified);
  assert.equal(bytes(host), bytes(first));
  assert.equal(await host.command('confirm'), 'ok');
  assert.equal((await host.read(status, { ticket })).state, 'applied');
  assert.equal(host.file(), original);
  assert.equal(await host.command('confirm'), 'no');
  const items = await list(host);
  assert.deepEqual(items.map(i => i.action), ['rollback', 'edit']);
  await host.read(propose, { ...await target(host), history_id }, 'no_change');
  await host.read(propose, { ...await target(host), history_id: items[0].history_id });
  await review(host);
  assert.equal(host.file(), modified);
  assert.equal((await list(host)).length, 3);
});

test('the local restore button binds the previewed record, preserves new metadata and cannot replay', options, async t => {
  const host = await launchEdit(t);
  const original = host.file();
  await change(host);
  assert.equal(await host.command('rename'), 'ok');
  const modified = host.file();
  assert.equal(await host.command('local_preview'), 'ok');
  assert.equal(await host.command('local_click'), 'no');
  assert.equal(await host.command('local_shown'), 'ok');
  assert.equal(await host.command('confirm'), 'no');
  assert.equal(host.file(), modified);
  assert.equal(await host.command('local_click'), 'ok');
  assert.equal(await host.command('local_click'), 'no');
  const route = body => body.split('\n').filter(line => !/^group\.g1\.(name|note)=/.test(line));
  assert.deepEqual(route(host.file()), route(original));
  const metadata = body => body.split('\n').filter(line => /^group\.g1\.(name|note)=/.test(line));
  assert.deepEqual(metadata(host.file()), metadata(modified));
  assert.equal((await list(host)).length, 2);
});

test('local history works with sharing denied and the service shut down, including older versions', options, async t => {
  const host = await launch(t, false, true, false);
  const original = host.file();
  for (const steps of [relays, []]) {
    await host.read(edit, { ...await target(host), relays: steps });
    await review(host);
  }
  const { records } = decode(host);
  assert.equal(records.length, 2);
  const ref = await target(host);
  await host.read(history, ref, 'forbidden');
  await host.read(propose, { ...ref, history_id: records[1].id }, 'forbidden');
  assert.equal(await host.command('disconnect'), 'ok');
  assert.equal(await host.command('local_id ' + records[1].id), 'ok');
  assert.equal(await host.command('local_shown'), 'ok');
  assert.equal(await host.command('local_click'), 'ok');
  assert.equal(host.file(), original);
  assert.equal(decode(host).records.length, 3);
});

test('a moved inactive board recovers its entire adaptive exit without switching the selected board', options, async t => {
  const host = await launchEdit(t);
  const old = host.file();
  const ref = await target(host, 2);
  await host.read(edit, { ...ref, relays: [node(7)], exit: { kind: 'fixed', endpoint: 6 } });
  await review(host);
  const [saved] = await list(host, 2);
  assert.equal(await host.command('swap_aliases'), 'ok');
  assert.deepEqual(await list(host, 2), []);
  assert.deepEqual(await list(host, 3), [saved]);
  const args = { ...await target(host, 3), history_id: saved.history_id };
  const plan = await host.read(propose, args);
  assert.equal(plan.exit_policy, 'replace');
  assert.equal(plan.exit_kind, 'pool');
  assert.equal(plan.before.exit_kind, 'fixed');
  assert.deepEqual(plan.steps.at(-1).unplugged, [9]);
  await review(host);
  assert.equal((await host.read('list_wire_boards')).active_board, 1);
  const group = body => body.split('\n').filter(s => s.startsWith('group.g2.'));
  assert.deepEqual(group(host.file()), group(old));
});

test('retention is per identity, newest first, with no cross-board eviction', options, async t => {
  const host = await launchEdit(t);
  const other = await change(host, 2, [node(7)]);
  const ids = [];
  for (let i = 0; i < 22; i++) ids.unshift((await change(host, 1, i % 2 ? [node(5)] : [])).history_id);
  assert.deepEqual((await list(host)).map(i => i.history_id), ids.slice(0, 20));
  assert.deepEqual((await list(host, 2)).map(i => i.history_id), [other.history_id]);
  await host.read(propose, { ...await target(host), history_id: ids[20] }, 'not_found');
  assert.equal(decode(host).records.length, 21);
});

test('an unavailable unplugged member disables the record instead of dropping it', options, async t => {
  const host = await launchEdit(t);
  const { history_id } = await change(host);
  const saved = decode(host);
  const step = saved.records[0].steps[1];
  assert.ok(step.members[1].startsWith('-'));
  step.members[1] = '-' + 'a'.repeat(64);
  inject(host, saved);
  assert.equal(await host.command('refresh'), 'ok');
  const [item] = await list(host);
  assert.equal(item.available, false);
  assert.deepEqual(item.resolved_path, []);
  await host.read(propose, { ...await target(host), history_id }, 'unavailable');
  assert.equal(await host.command('local_preview'), 'no');
});

test('staged records become visible only if the preview replacement succeeded', options, async t => {
  const host = await launchEdit(t);
  const original = host.file();
  const { history_id } = await change(host);
  const modified = host.file();
  const staged = { ...decode(host), pending_after: hash(modified) };
  inject(host, staged);
  const frozen = bytes(host);
  writeFileSync(host.ini, original);
  assert.equal(await host.command('refresh'), 'ok');
  assert.deepEqual(await list(host), []);
  assert.equal(bytes(host), frozen);
  writeFileSync(host.ini, modified);
  assert.equal(await host.command('refresh'), 'ok');
  assert.deepEqual((await list(host)).map(i => i.history_id), [history_id]);
  assert.equal(bytes(host), frozen);
  await host.read(propose, { ...await target(host), history_id });
  await review(host);
  assert.equal(host.file(), original);
  assert.equal(decode(host).pending_after, '');
  assert.equal((await list(host)).length, 2);
});

test('an archive changed after preview invalidates that restore even when the route aliases stay the same', options, async t => {
  const host = await launchEdit(t);
  const args = await change(host);
  const before = host.file();
  const { ticket } = await host.read(propose, args);
  assert.equal(await host.command('prepare'), 'ok');
  assert.equal(await host.command('shown'), 'ok');
  const saved = decode(host);
  saved.records[0].positions[0].x = 0.125;
  inject(host, saved);
  const latest = bytes(host);
  assert.equal(await host.command('confirm'), 'no');
  assert.equal((await host.read(status, { ticket })).state, 'stale');
  assert.equal(host.file(), before);
  assert.equal(bytes(host), latest);
});

for (const fault of ['bad_checksum', 'duplicate_member', 'out_of_range_position', 'unknown_field', 'unsupported_version']) {
  test('corrupt history fails closed without overwriting either file: ' + fault, options, async t => {
    const host = await launchEdit(t);
    await change(host);
    const before = host.file();
    const saved = decode(host);
    const row = saved.records[0];
    if (fault === 'duplicate_member') row.steps[1].members[1] = '-' + row.steps[0].members[0];
    if (fault === 'out_of_range_position') row.positions[0].x = 1.5;
    if (fault === 'unknown_field') row.name = 'unexpected';
    if (fault === 'unsupported_version') saved.v = 2;
    if (fault === 'bad_checksum') writeFileSync(host.archive, '0'.repeat(64) + bytes(host).slice(64));
    else inject(host, saved);
    const damaged = bytes(host);
    assert.equal(await host.command('refresh'), 'ok');
    const ref = await target(host);
    await host.read(history, ref, 'unavailable');
    assert.equal(await host.command('local_preview'), 'no');
    const { ticket } = await host.read(edit, { ...ref, relays: [] });
    assert.equal(await host.command('prepare'), 'ok');
    assert.equal(await host.command('shown'), 'ok');
    assert.equal(await host.command('confirm'), 'no');
    assert.equal((await host.read('get_wire_edit_status', { ticket })).state, 'rejected');
    assert.equal(host.file(), before);
    assert.equal(bytes(host), damaged);
  });
}

test('an exclusive writer blocks a second save, and no phantom history is created', options, async t => {
  const host = await launchEdit(t);
  const original = host.file();
  await host.read(edit, { ...await target(host), relays });
  assert.equal(await host.command('prepare'), 'ok');
  assert.equal(await host.command('shown'), 'ok');
  const lock = host.archive + '.lock';
  writeFileSync(lock, 'locked', { flag: 'wx' });
  try {
    assert.equal(await host.command('confirm'), 'no');
    assert.equal(readFileSync(lock, 'utf8'), 'locked');
    assert.equal(host.file(), original);
    assert.equal(existsSync(host.archive), false);
    assert.deepEqual(await list(host), []);
  } finally { unlinkSync(lock); }
});

test('history access requires separate desktop permission', options, async t => {
  const host = await launch(t);
  const ref = await target(host);
  await host.read(history, ref, 'forbidden');
  for (const name of [preview, propose])
    await host.read(name, { ...ref, history_id: 'a'.repeat(32) }, 'forbidden');
  await host.read(status, { ticket: 'a'.repeat(32) }, 'forbidden');
});

for (const [event, state] of [['decline', 'declined'], ['expire', 'expired'], ['manual_target', 'stale'],
  ['edit_private', 'stale'], ['disk_change', 'stale']]) {
  test('no restoration or extra backup after ' + event, options, async t => {
    const host = await launchEdit(t);
    const ref = await change(host);
    const raw = bytes(host);
    const { ticket } = await host.read(propose, ref);
    assert.equal(await host.command('prepare'), 'ok');
    assert.equal(await host.command('shown'), 'ok');
    assert.equal(await host.command(event), 'ok');
    const original = host.file();
    assert.equal(await host.command('confirm'), 'no');
    assert.equal((await host.read(status, { ticket })).state, state);
    assert.equal(host.file(), original);
    assert.equal(bytes(host), raw);
    if (event === 'manual_target') {
      await host.read(propose, { ...await target(host), history_id: ref.history_id }, 'editing');
      assert.equal(await host.command('local_preview'), 'no');
    }
  });
}
