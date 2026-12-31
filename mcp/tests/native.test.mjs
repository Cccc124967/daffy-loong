import assert from 'node:assert/strict';
import { createHmac, randomBytes } from 'node:crypto';
import { createConnection } from 'node:net';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { child, client } from './client.mjs';
import { pipeBackend } from '../pipe.mjs';

const binary = fileURLToPath(new URL('../.build/mock_host.exe', import.meta.url));
const native = (title, fn) => test(title, { timeout: 12000, skip: process.platform !== 'win32' }, fn);
const propose = 'propose_core_update';
const status = 'get_proposal_status';
const download = { action: 'download', revision: '10' };

async function launch(t, restricted = false) {
  const command = child(t, binary, restricted ? ['restricted'] : [], {
    LOCALAPPDATA: fileURLToPath(new URL('../.build/mock-profile/', import.meta.url)),
  });
  const secret = await command();
  assert.ok(/^[0-9a-f]{64}$/.test(secret));
  const call = client(t, ['--pipe', '--allow=config,updates,traffic,conflicts,topology'], { FC_MCP_SECRET: secret });
  async function read(name, args, error) {
    const response = await call(name, args);
    const raw = JSON.stringify(response);
    assert.ok(!raw.includes(secret) && !raw.includes('SECRET-'), 'private value leaked');
    const { result } = response;
    assert.ok(result, 'unexpected RPC error');
    if (error) {
      assert.equal(result.isError, true);
      assert.equal(result.content[0].text, error);
      return;
    }
    assert.equal(result.isError, undefined, result.content[0].text);
    assert.equal(result.structuredContent.source, 'desktop');
    assert.deepEqual(JSON.parse(result.content[0].text), result.structuredContent);
    return result.structuredContent;
  }
  return { call, read, command, secret };
}

native('MCP stdio to Windows pipe returns only sanitized, current presentation data', async t => {
  const { read, command, secret } = await launch(t);
  assert.equal((await read('get_status')).tun, 'unknown');
  assert.equal((await read('get_status')).running_version, 'v1.2.1');
  assert.equal((await read('get_core_versions')).current, 'v1.2.3');
  assert.equal((await read('get_config_summary')).nodes, 2);
  assert.deepEqual((await read('list_routes')).items, [{ index: 1, hops: 2 }]);
  assert.deepEqual((await read('list_nodes', { offset: 1 })).items, [{ index: 2, protocol: 'other', udp: true }]);
  assert.equal((await read('get_conflicts')).warnings, 1);
  const traffic = await read('get_traffic');
  assert.equal(traffic.connections, -1);
  assert.equal(traffic.down_bytes, '18446744073709551615');
  const backend = pipeBackend(secret);
  const group = await Promise.all(Array.from({ length: 24 }, () => backend.call('get_status', {})));
  assert.ok(group.every(x => x.applied_revision === '42'));
  await command('age');
  await read('get_status', {}, 'unavailable');
  await command('empty');
  await read('get_config_summary', {}, 'unavailable');
  await command('malformed');
  const bad = await read('get_core_versions');
  assert.equal(bad.latest, '');
  assert.equal(bad.can_download, false);
});

native('the host denies extra grants even if a client enables every tool', async t => {
  const { read, call, command } = await launch(t, true);
  await read('get_status');
  for (const name of ['get_traffic', 'get_conflicts', 'get_config_summary', 'list_routes', 'list_nodes'])
    await read(name, {}, 'forbidden');
  await read(propose, download, 'forbidden');
  await read('list_wire_boards', {}, 'forbidden');
  await read('get_wire_board', { board: 1, revision: '1' }, 'forbidden');
  await read('list_wire_candidates', { board: 1, revision: '1', step: 2 }, 'forbidden');
  await read('list_wire_endpoints', { revision: '1' }, 'forbidden');
  for (const name of ['approve', 'stop_core', 'enable_tun', 'disable_protection', 'start_hotspot'])
    assert.equal((await call(name)).error.code, -32602);
  assert.equal(await command('yes'), '0');
});

native('only a matching local approval can submit a preview, exactly once', async t => {
  const { command, call, read } = await launch(t);
  await read(propose, { ...download, revision: '9' }, 'stale');
  await read(propose, { ...download, action: 'install' }, 'not_ready');
  const { ticket, target, state, target_policy } = await read(propose, download);
  assert.equal(target_policy, 'latest_at_download');
  assert.equal(state, 'pending');
  assert.equal(target, 'v1.3.0');
  assert.equal((await call('approve', { ticket })).error.code, -32602);
  await read(propose, download, 'busy');
  assert.equal(await command('wrong'), '0');
  assert.equal((await read(status, { ticket })).state, 'pending');
  assert.equal(await command('yes'), '1');
  assert.equal(await command('yes'), '1');
  assert.equal((await read(status, { ticket })).state, 'submitted');
  await command('installable');
  const next = await read(propose, { ...download, action: 'install' });
  assert.equal(next.target, 'v1.3.0');
  assert.equal(next.target_policy, 'verified_package');
  await read(status, { ticket }, 'not_found');
  assert.equal(await command('fail'), '2');
  assert.equal((await read(status, { ticket: next.ticket })).state, 'rejected');
});

native('decline, timeout, fresh-view mismatch, republish and automatic rollback guard', async t => {
  const { command, read } = await launch(t);
  for (const [cmd, outcome] of [['no', 'declined'], ['expire', 'expired'], ['stale', 'stale'], ['change', 'stale']]) {
    const { ticket } = await read(propose, { ...download, action: 'rollback' });
    assert.equal(await command(cmd), '0');
    assert.equal(await command('yes'), '0');
    assert.equal((await read(status, { ticket })).state, outcome);
  }
  await command('auto');
  assert.equal((await read('get_core_versions')).can_rollback, false);
  await read(propose, { revision: '11', action: 'rollback' }, 'not_ready');
});

native('desktop dispatch rechecks the preview and never misreports a throwing submit as rejected', async t => {
  const { command, read } = await launch(t);
  for (const [action, event, count, state] of [
    ['check', 'race', '0', 'rejected'],
    ['check', 'throw', '1', 'unknown_result'],
    ['rollback', 'yes', '2', 'submitted'],
  ]) {
    const { ticket } = await read(propose, { action, revision: '10' });
    assert.equal(await command(event), count);
    assert.equal((await read(status, { ticket })).state, state);
    assert.equal(await command('yes'), count);
  }
});

// Negative tests send only to the randomly keyed fixture in this process.
native('invalid MAC, wrong direction and replays never enqueue a second request', async t => {
  const { secret, command } = await launch(t);
  const key = Buffer.from(secret, 'hex');
  const mac = s => createHmac('sha256', key).update(s).digest('hex');
  const path = '\\\\.\\pipe\\FuckingClash.MCP.' + mac('FuckingClash.MCP.v1').slice(0, 32);
  const json = JSON.stringify({ v: 1, id: randomBytes(16).toString('hex'), tool: propose, args: download });
  const raw = tag => new Promise((resolve, reject) => {
    const socket = createConnection({ path }, () => socket.write(tag + ' ' + json + '\n'));
    let buffer = '';
    socket.on('data', chunk => { buffer += chunk; if (buffer.includes('\n')) socket.destroy(); });
    socket.on('error', error => {
      // DisconnectNamedPipe rejects invalid authentication without a reply.
      if (error.code !== 'EPIPE' || error.syscall !== 'read' || buffer) reject(error);
    });
    socket.on('close', () => resolve(buffer));
  });
  assert.equal(await raw('0'.repeat(64)), '');
  assert.equal(await raw(mac('response\n' + json)), '');
  assert.equal(await command('yes'), '0');
  const tag = mac('request\n' + json);
  const response = await raw(tag);
  assert.equal(response.slice(0, 64), mac('response\n' + response.slice(65, -1)));
  assert.equal(JSON.parse(response.slice(65)).data.state, 'pending');
  assert.equal(await command('no'), '0');
  assert.equal(JSON.parse((await raw(tag)).slice(65)).error, 'forbidden');
  assert.equal(await command('yes'), '0');
});

native('home selection, pins, fixed exit and pool exit survive serialization independently of core state', async t => {
  const { read, command } = await launch(t);
  await command('core_idle');
  assert.equal((await read('get_status')).phase, 'stopped');
  await read('get_config_summary', {}, 'unavailable');
  const list = await read('list_wire_boards', { limit: 5 });
  const { revision } = list;
  assert.equal(list.view, 'home_preview');
  assert.equal(list.metrics, 'snapshot');
  assert.equal(list.total, list.endpoints + 3);
  assert.equal(list.active_board, 1);
  assert.equal(list.draft_open, true);
  assert.deepEqual(list.items.map(b => b.kind), ['draft', 'saved', 'saved', 'single', 'single']);
  assert.deepEqual(list.items.map(b => b.pin), [0, 2, 0, 3, 1]);
  assert.deepEqual(list.items.map(b => b.selected), [false, true, false, false, false]);
  assert.equal(list.items[0].editing_board, 1);
  const fixed = await read('get_wire_board', { revision, board: 1 });
  assert.deepEqual(fixed.summary, list.items[1]);
  assert.equal(fixed.summary.exit_kind, 'fixed');
  assert.deepEqual(fixed.resolved_path, [5, 1, 4]);
  assert.deepEqual(fixed.items.map(s => [s.upstream, s.downstream]), [[0, 2], [1, 3], [2, 0]]);
  assert.ok(fixed.items.every(s => s.from_device && s.to_exit));
  const pool = await read('list_wire_candidates', { revision, board: 1, step: 2 });
  assert.equal(pool.strategy, 'latency');
  assert.equal(pool.downstream, 3);
  assert.deepEqual(pool.items.map(e => [e.order, e.region, e.rank, e.linked, e.in_path]),
    [[1, 'JP', 1, true, true], [2, 'HK', 0, false, false], [3, 'SG', 2, true, false]]);
  assert.ok(pool.items[1].delay_ms < pool.items[0].delay_ms);
  const second = await read('get_wire_board', { revision, board: 2 });
  assert.equal(second.summary.pools, 2);
  assert.equal(second.summary.exit_kind, 'pool');
  assert.equal(second.items[1].collapsed, true);
  assert.equal(second.items[1].role, 'exit');
  const tail = await read('list_wire_candidates', { revision, board: 2, step: 2 });
  assert.equal(tail.strategy, 'fastest');
  assert.equal(tail.downstream, 0);
  const best = tail.items.find(e => e.selected);
  assert.equal(best.endpoint, 4);
  assert.deepEqual(tail.items.map(e => e.rank), [1, 2, 3]);
  assert.ok(tail.items.every(e => e.speed_mbps === null && !e.retired));
  assert.ok(tail.items[1].delay_ms < best.delay_ms);
  assert.equal(best.endpoint, second.summary.exit_endpoint);
  assert.deepEqual(second.resolved_path, [1, best.endpoint]);
  const endpoints = await read('list_wire_endpoints', { revision, offset: 3, limit: 1 });
  assert.equal(endpoints.items[0].endpoint, 4);
  assert.equal(endpoints.items[0].region, 'US');
  assert.equal(endpoints.items[0].catalog_group, 2);
  assert.equal(endpoints.items[0].local, false);
  await command('board_single');
  const next = await read('list_wire_boards');
  assert.equal(next.active_board, 4);
  const single = await read('get_wire_board', { revision: next.revision, board: 4 });
  assert.equal(single.summary.selected, true);
  assert.deepEqual(single.resolved_path, [2]);
  assert.equal(single.summary.exit_kind, 'fixed');
});

native('moving favorites across an empty slot preserves both saved and single slot numbers', async t => {
  const { read, command } = await launch(t);
  const before = await read('list_wire_boards', { limit: 5 });
  await command('board_pin_gap');
  await read('get_wire_board', { revision: before.revision, board: 1 }, 'stale');
  const after = await read('list_wire_boards', { limit: 5 });
  assert.deepEqual(after.items.map(b => b.pin), [0, 3, 0, 4, 1]);
  for (const board of [1, 3, 4]) {
    const row = await read('get_wire_board', { revision: after.revision, board });
    assert.deepEqual(row.summary, after.items[board]);
  }
});

native('draft stays separate, disconnected and all-unplugged pools cannot yield an effective path', async t => {
  const { read, command } = await launch(t);
  async function draft(action) {
    if (action) await command(action);
    const { revision } = await read('list_wire_boards');
    return read('get_wire_board', { revision, board: 0 });
  }
  const broken = await draft();
  assert.deepEqual(broken.issues, ['disconnected']);
  assert.deepEqual(broken.resolved_path, []);
  assert.deepEqual(broken.items.map(s => [s.from_device, s.to_exit]), [[true, false], [false, true], [false, true]]);
  assert.equal(broken.items[1].upstream, -1);
  const candidates = await read('list_wire_candidates', { revision: broken.revision, board: 0, step: 2 });
  assert.ok(candidates.items[0].selected);
  assert.ok(candidates.items.every(item => !item.in_path));
  const replaced = await draft('board_replace');
  assert.deepEqual(replaced.resolved_path, [5, 1, 7]);
  assert.equal(replaced.summary.exit_endpoint, 7);
  assert.equal((await read('get_wire_board', { revision: replaced.revision, board: 1 })).summary.exit_endpoint, 4);
  const off = await draft('board_unplug');
  assert.deepEqual(off.issues, ['no_linked_candidates']);
  assert.equal(off.items[1].endpoint, 0);
  assert.equal(off.items[1].linked, 0);
  assert.deepEqual(off.resolved_path, []);
  const offPool = await read('list_wire_candidates', { revision: off.revision, board: 0, step: 2 });
  assert.equal(offPool.winner, 0);
  assert.ok(offPool.items.every(i => !i.linked && !i.selected && !i.in_path && !i.rank));
  assert.deepEqual((await draft('board_link')).resolved_path, [5, 2, 7]);
  const cleared = await draft('board_clear');
  assert.ok(cleared.issues.includes('missing_start'));
  assert.equal(cleared.summary.exit_endpoint, 7);
  assert.equal(cleared.summary.exit_kind, 'fixed');
  assert.deepEqual(cleared.resolved_path, []);
  assert.deepEqual((await draft('board_empty')).issues, ['empty_board']);
  const empty = await draft('board_pool');
  assert.equal(empty.summary.exit_kind, 'pool');
  assert.equal(empty.summary.exit_endpoint, 0);
  assert.deepEqual(empty.issues, ['empty_pool']);
  await command('board_invalid');
  await read('list_wire_boards', {}, 'unavailable');
  await command('board_close');
  const closed = await read('list_wire_boards');
  assert.equal(closed.draft_open, false);
  await read('get_wire_board', { revision: closed.revision, board: 0 }, 'not_found');
});

native('pagination is pinned to the projected topology, not the updater or private text', async t => {
  const { command, read } = await launch(t);
  const { revision } = await read('list_wire_boards');
  const page = { revision, limit: 1, offset: 1 };
  await read(propose, { action: 'check', revision: '10' });
  assert.equal(await command('yes_wait'), '1');
  await read('get_core_versions', {}, 'unavailable');
  await read(propose, download, 'unavailable');
  assert.equal((await read('list_wire_boards', page)).revision, revision);
  await command('change');
  await command('board_rename');
  assert.equal((await read('list_wire_boards', page)).revision, revision);
  const before = await read('get_wire_board', { ...page, board: 1 });
  assert.deepEqual(before.resolved_path, [1]);
  assert.equal(before.items[0].step, 2);
  const args = { ...page, step: 2, board: 1 };
  assert.equal((await read('list_wire_candidates', args)).items[0].rank, 0);
  await read('list_wire_candidates', { ...args, step: 1 }, 'not_found');
  await read('get_wire_board', { ...page, board: 10000 }, 'not_found');
  await command('board_rotate');
  await read('list_wire_boards', page, 'stale');
  await read('get_wire_board', { ...page, board: 0 }, 'stale');
  await read('list_wire_candidates', args, 'stale');
  await read('list_wire_endpoints', page, 'stale');
  const next = await read('list_wire_boards');
  const changed = await read('get_wire_board', { board: 0, revision: next.revision });
  assert.equal(changed.items[1].strategy, 'fastest');
  assert.equal(changed.items[1].collapsed, true);
  await command('age');
  await read('list_wire_boards', {}, 'unavailable');
});
