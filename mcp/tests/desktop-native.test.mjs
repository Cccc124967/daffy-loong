import assert from 'node:assert/strict';
import { test } from 'node:test';
import { mkdtempSync, readFileSync, rmdirSync, unlinkSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { setTimeout as wait } from 'node:timers/promises';
import { child, meta, rpc } from './client.mjs';

const build = fileURLToPath(new URL('../.build/', import.meta.url));
const options = { skip: process.platform !== 'win32', timeout: 25000 };

async function start(t, basic = false) {
  const dir = mkdtempSync(join(build, 'wire-test-'));
  const profile = join(dir, 'FuckingClash');
  const ini = join(profile, 'preview.ini');
  const command = child(t, join(build, 'mock_host.exe'), [basic ? '--desktop-base' : '--desktop-test'], { LOCALAPPDATA: dir });
  t.after(() => {
    for (const file of [ini, join(profile, 'wire-history.v1')]) if (existsSync(file)) unlinkSync(file);
    if (existsSync(profile)) rmdirSync(profile);
    rmdirSync(dir);
  });
  const json = await command();
  const args = [join(build, 'mcp', 'server.mjs'), '--desktop'];
  if (!basic) args.push('--allow=updates,topology,drafts,edits,history');
  assert.deepEqual(JSON.parse(json), { mcpServers: { 'daffy-loong': { command: 'node', args } } });
  assert.match(readFileSync(join(build, 'mcp', 'pipe.mjs'), 'utf8'), /Pair\.v1\.Test'/);
  function connect(owner, config = args) {
    const send = child(owner, process.execPath, config, { FC_MCP_SECRET: '' });
    let id = 0;
    return async (name, input = {}, failure) => {
      const raw = await send(rpc(++id, 'tools/call', { _meta: meta, name, arguments: input }));
      assert.doesNotMatch(raw, /SECRET|preview\.ini|AI 线路|node\.exe/i);
      const { result } = JSON.parse(raw);
      assert.ok(result, raw);
      if (failure) {
        assert.equal(result.isError, true);
        assert.equal(result.content[0].text, failure);
        return;
      }
      assert.equal(result.isError, undefined, raw);
      assert.equal(result.structuredContent.source, 'desktop');
      return result.structuredContent;
    };
  }
  async function state(expected) {
    for (let i = 0; i < 80; ++i) {
      if (await command('state') === expected) return;
      await wait(45);
    }
    assert.fail('missing session state ' + expected);
  }
  return { command, state, connect, args, file: () => readFileSync(ini, 'utf8') };
}

test('default desktop JSON lists just two read-only tools before and after pairing', options, async t => {
  const { command, args, state, file } = await start(t, true);
  const before = file();
  const send = child(t, process.execPath, args, { FC_MCP_SECRET: '' });
  let id = 0;
  const request = async (method, params = {}) =>
    JSON.parse(await send(rpc(++id, method, { _meta: meta, ...params })));
  const tools = async () => (await request('tools/list')).result.tools.map(x => x.name).sort();
  assert.deepEqual(await tools(), ['get_core_versions', 'get_status']);
  await state('pair');
  assert.equal(await command('allow'), 'ok');
  await state('connected');
  assert.deepEqual(await tools(), ['get_core_versions', 'get_status']);
  for (const name of await tools()) {
    const { result } = await request('tools/call', { name, arguments: {} });
    assert.equal(result.structuredContent.source, 'desktop');
  }
  const denied = await request('tools/call', { name: 'propose_core_update', arguments: { action: 'check', revision: '10' } });
  assert.equal(denied.error.code, -32602);
  assert.equal(await command('open'), 'no');
  assert.equal(await command('submissions'), '0');
  assert.equal(file(), before);
});

test('desktop CLI binds a single approved Node process, checks scopes and revokes on exit', options, async t => {
  const { connect, command, args, state } = await start(t);
  await t.test('grant mismatch', async u => {
    const denied = connect(u, args.slice(0, 2));
    await denied('get_status', {}, 'unavailable');
    await wait(450);
    assert.equal(await command('state'), 'listening');
  });
  await t.test('decline', async u => {
    const denied = connect(u);
    await state('pair');
    assert.equal(await command('deny'), 'ok');
    await state('off');
    await denied('get_status', {}, 'unavailable');
  });
  assert.equal(await command('restart'), 'ok');
  await t.test('process exit', async u => {
    const read = connect(u);
    await state('pair');
    assert.equal(await command('wrong'), 'no');
    await read('get_status', {}, 'unavailable');
    assert.equal(await command('allow'), 'ok');
    await state('connected');
    assert.equal((await read('get_status')).running_version, 'v1.2.1');
    assert.equal(await command('allow'), 'no');
  });
  await state('off');
});

test('desktop session requires displayed, current approval for updates, routes and history', options, async t => {
  const { command, state, connect, file } = await start(t);
  const read = connect(t);
  await state('pair');
  assert.equal(await command('allow'), 'ok');
  await state('connected');
  const propose = () => read('propose_core_update', { action: 'check', revision: '10' });
  for (const outcome of ['declined', 'submitted', 'stale']) {
    const { ticket } = await propose();
    assert.equal(await command('open'), 'update');
    assert.equal(await command('yes'), 'mcpSession.stale');
    assert.equal(await command('shown'), 'ok');
    if (outcome === 'stale') await command('change');
    await command(outcome === 'declined' ? 'no' : 'yes');
    assert.equal((await read('get_proposal_status', { ticket })).state, outcome);
    assert.equal(await command('yes'), 'mcpSession.stale');
    if (outcome === 'submitted') {
      await read('get_core_versions', {}, 'unavailable');
      await wait(1050);
      await state('connected'); // next desktop sample
    }
  }
  assert.equal(await command('submissions'), '1');
  const revision = async () => (await read('list_wire_boards')).revision;
  const edit = async () => read('propose_wire_edit',
    { revision: await revision(), board: 1, relays: [{ kind: 'node', endpoint: 7 }] });
  const before = file();
  await edit();
  assert.equal(await command('blocked'), 'mcpSession.blocked');
  await edit();
  assert.equal(await command('open'), 'edit');
  assert.equal(await command('shown'), 'ok');
  assert.equal(await command('busy'), 'mcpSession.blocked');
  assert.equal(file(), before);
  const apply = async kind => {
    assert.equal(await command('open'), kind);
    assert.equal(await command('shown'), 'ok');
    assert.equal(await command('yes'), 'mcpSession.applied');
    assert.equal(await command('yes'), 'mcpSession.stale');
  };
  await edit();
  await apply('edit');
  assert.notEqual(file(), before);
  const query = { revision: await revision(), board: 1 };
  const { items } = await read('list_wire_history', query);
  await read('propose_wire_rollback', { ...query, history_id: items[0].history_id });
  await apply('edit');
  assert.equal(file(), before);
  await read('propose_wire_plan', { revision: await revision(), relays: [], exit: { kind: 'fixed', endpoint: 7 } });
  await apply('create');
  assert.match(file(), /AI 线路/);
  await edit();
  assert.equal(await command('open'), 'edit');
  assert.equal(await command('shown'), 'ok');
  assert.equal(await command('stale'), 'mcpSession.stale');
  assert.match(file(), /tun=true/);
  assert.equal(await command('stop'), 'ok');
  await state('off');
  await read('get_status', {}, 'disconnected');
});
