import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { PassThrough, Readable } from 'node:stream';
import { client, meta, rpc, server } from './client.mjs';
import { serve } from '../rpc.mjs';
import { serialCalls } from '../pipe.mjs';

function cli(args, lines = []) {
  return spawnSync(process.execPath, [server, ...args], {
    encoding: 'utf8', windowsHide: true, timeout: 4000, input: lines.join('\n') + '\n',
    env: { ...process.env, FC_MCP_SECRET: 'invalid-test-value' },
  });
}
function query(...lines) {
  const child = cli(['--demo'], lines);
  assert.equal(child.status, 0);
  assert.equal(child.stderr, '');
  return child.stdout.trim().split('\n').map(x => JSON.parse(x));
}
function handshake(protocolVersion) {
  return rpc(1, 'initialize', { protocolVersion, clientInfo: { name: 'test', version: '1' }, capabilities: {} });
}
async function stream(catalog, chunks) {
  const output = new PassThrough();
  let text = '';
  output.on('data', chunk => { text += chunk; });
  await serve(catalog, Readable.from(chunks), output);
  return text.trim().split('\n').map(x => JSON.parse(x));
}

test('no implicit startup, no fallback to simulated data for a bad pipe key', () => {
  for (const args of [[], ['--pipe'], ['--demo', '--allow=all'], ['--demo', '--pipe'], ['--url=invalid-test-value']]) {
    const p = cli(args);
    assert.equal(p.status, 2);
    assert.equal(p.stdout, '');
    assert.ok(!p.stderr.includes('invalid-test-value'));
  }
});

test('legacy initialization, protocol fallback, list and call work on one stdio connection', () => {
  for (const version of ['2025-06-18', '2025-11-25', '2024-11-05']) {
    const [init, early, list, call] = query(
      handshake(version), rpc(2, 'tools/list'), rpc(undefined, 'notifications/initialized'),
      rpc(3, 'tools/list'), rpc('req', 'tools/call', { name: 'get_status' }));
    assert.equal(init.result.protocolVersion, version === '2024-11-05' ? '2025-11-25' : version);
    assert.equal(init.result.serverInfo.name, 'daffy-loong');
    assert.equal(early.error.code, -32602);
    assert.deepEqual(list.result.tools.map(t => t.name), ['get_status', 'get_core_versions']);
    assert.ok(list.result.tools.every(t => t.inputSchema && t.outputSchema && t.annotations.readOnlyHint));
    assert.equal(call.id, 'req');
    assert.equal(call.result.structuredContent.source, 'demo');
    assert.equal(call.result.resultType, undefined);
  }
});

test('modern discovery, per-request metadata, ping and errors', () => {
  const [discover, list, ping, unsupported, missing, unknown] = query(
    rpc(1, 'server/discover', { _meta: meta }), rpc(2, 'tools/list', { _meta: meta }),
    rpc(3, 'ping', { _meta: meta }),
    rpc(4, 'tools/list', { _meta: { ...meta, 'io.modelcontextprotocol/protocolVersion': '2099-01-01' } }),
    rpc(5, 'server/discover'), rpc(6, 'no_such_method', { _meta: meta }));
  assert.deepEqual(discover.result.supportedVersions, ['2026-07-28', '2025-11-25', '2025-06-18']);
  for (const reply of [discover, list, ping]) {
    assert.equal(reply.result.resultType, 'complete');
    assert.equal(reply.result._meta['io.modelcontextprotocol/serverInfo'].name, 'daffy-loong');
  }
  assert.equal(unsupported.error.code, -32022);
  assert.equal(missing.error.code, -32602);
  assert.equal(unknown.error.code, -32601);
});

test('interactive stdio demo shows pending proposals only, without an approval tool', async t => {
  const call = client(t, ['--demo', '--allow=updates,config']);
  const { revision } = (await call('get_core_versions')).result.structuredContent;
  const { ticket, state } = (await call('propose_core_update', { revision, action: 'check' })).result.structuredContent;
  assert.equal(state, 'pending');
  assert.equal((await call('approve', { ticket })).error.code, -32602);
  assert.equal((await call('get_proposal_status', { ticket })).result.structuredContent.state, 'pending');
  assert.equal((await call('list_nodes', { limit: 0 })).result.isError, true);
  assert.equal((await call('get_conflicts')).error.code, -32602);
});

test('bounded frame reader resynchronizes after bad UTF-8, malformed JSON, batch and long input', async () => {
  const valid = Buffer.from(rpc('龙', 'ping') + '\r\n');
  const output = await stream({}, [
    Buffer.from([0xff, 0x0a]), '{\n[]\n', 'x'.repeat(65536), 'x\n',
    valid.subarray(0, valid.indexOf('龙') + 1), valid.subarray(valid.indexOf('龙') + 1),
    rpc(2, 'ping').padEnd(65536, ' ') + '\r\n',
  ]);
  assert.deepEqual(output.map(m => m.error?.code ?? m.id), [-32700, -32700, -32600, -32600, '龙', 2]);
});

test('notifications do not invoke tools, cancelled jobs do not answer and exceptions are scrubbed', async () => {
  let calls = 0;
  let cancelled = false;
  const catalog = {
    async call(name, args, signal) {
      ++calls;
      if (name === 'bad') throw new Error('private backend message');
      await new Promise(resolve => signal.addEventListener('abort', resolve, { once: true }));
      cancelled = true;
    },
  };
  const invoke = (id, name) => rpc(id, 'tools/call', { _meta: meta, name });
  const res = await stream(catalog, [[invoke(undefined, 'ignore'), invoke(1, 'slow'),
    rpc(undefined, 'notifications/cancelled', { requestId: 1 }), invoke(2, 'bad'), rpc(3, 'ping')].join('\n') + '\n']);
  assert.equal(calls, 2);
  assert.equal(cancelled, true);
  assert.deepEqual(res.map(x => x.id).sort(), [2, 3]);
  assert.equal(res.find(x => x.id === 2).error.code, -32603);
  assert.ok(!JSON.stringify(res).includes('private'));
});

test('cancelled or expired proposals never leave a blocked pipe queue', { timeout: 1500 }, async t => {
  let now = 0;
  t.mock.method(performance, 'now', () => now);
  let release;
  const held = new Promise(resolve => { release = resolve; });
  const sent = [];
  const call = serialCalls(async tool => {
    sent.push(tool);
    await held;
  });
  const head = call('get_status', {});
  const ctrl = new AbortController();
  const cancelled = call('propose_core_update', {}, ctrl.signal);
  const queued = call('propose_core_update', {});
  ctrl.abort();
  await assert.rejects(cancelled, { reason: 'cancelled' });
  now = 5001;
  release();
  await head;
  await assert.rejects(queued, { reason: 'timeout' });
  await call('get_core_versions', {});
  assert.deepEqual(sent, ['get_status', 'get_core_versions']);
});
