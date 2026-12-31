import test from 'node:test';
import assert from 'node:assert/strict';
import { createHmac } from 'node:crypto';
import { PassThrough, Readable } from 'node:stream';
import { setImmediate as tick } from 'node:timers/promises';
import { desktopBackend } from '../pipe.mjs';
import { createCatalog } from '../catalog.mjs';
import { serve } from '../rpc.mjs';
import { rpc } from './client.mjs';

const windows = { skip: process.platform !== 'win32', timeout: 6000 };
const path = '\\\\.\\pipe\\FuckingClash.MCP.Pair.v1.Test';
const token = '1'.repeat(32);
const secret = '2'.repeat(64);

test('desktop validates every grant before opening a pipe', windows, () => {
  const transport = () => assert.fail('unexpected connection');
  for (const allow of [['traffic', 'traffic'], ['Traffic'], ['all'], [''], ['drafts'], ['edits'], ['history']]) {
    assert.throws(() => desktopBackend(allow, { path, transport }), { reason: 'unavailable' });
  }
  assert.throws(() => desktopBackend([], { path: 'other', transport }), { reason: 'unavailable' });
});

test('stdio discovery remains available during approval and shutdown aborts the pending request', windows, async t => {
  let pending;
  const transport = (_path, line, signal) => new Promise((_, reject) => {
    pending = { line, signal };
    signal.addEventListener('abort', () => reject(new Error()), { once: true });
  });
  const backend = desktopBackend(['traffic'], { path, transport });
  t.after(() => backend.close());
  const catalog = createCatalog(backend, new Set(['traffic']));
  const output = new PassThrough();
  let text = '';
  output.on('data', chunk => { text += chunk; });
  const input = [
    rpc(1, 'initialize', { protocolVersion: '2025-11-25', clientInfo: { name: 'test', version: '1' }, capabilities: {} }),
    rpc(undefined, 'notifications/initialized'), rpc(2, 'tools/list'),
    rpc(3, 'tools/call', { name: 'get_status' }),
  ].map(line => line + '\n');
  await serve(catalog, Readable.from(input), output);
  const [init, listed, result] = text.trim().split('\n').map(line => JSON.parse(line).result);
  assert.equal(init.serverInfo.name, 'daffy-loong');
  assert.deepEqual(listed.tools.map(tool => tool.name), ['get_status', 'get_core_versions', 'get_traffic']);
  assert.equal(result.isError, true);
  assert.equal(result.content[0].text, 'unavailable');
  assert.equal(pending.line, 'hello:traffic\n');
  assert.equal(pending.signal.aborted, false);
  backend.close();
  assert.equal(pending.signal.aborted, true);
});

test('desktop approval transfers the key once and starts signed calls only after acknowledgement', windows, async t => {
  const mac = line => createHmac('sha256', Buffer.from(secret, 'hex')).update(line).digest('hex');
  const privatePath = '\\\\.\\pipe\\FuckingClash.MCP.' + mac('FuckingClash.MCP.v1').slice(0, 32);
  const responses = ['pending:' + token, 'pending', secret];
  const requests = [];
  const buffers = [];
  const ready = Promise.withResolvers();
  const ack = Promise.withResolvers();
  const transport = async (address, line) => {
    if (address === path) {
      requests.push(line);
      if (!responses.length) {
        ready.resolve();
        return ack.promise;
      }
      const buffer = Buffer.from(responses.shift());
      buffers.push(buffer);
      return buffer;
    }
    assert.equal(address, privatePath);
    const data = line.slice(65, -1);
    assert.equal(line.slice(0, 64), mac('request\n' + data));
    const { id, tool } = JSON.parse(data);
    assert.equal(tool, 'get_status');
    const body = JSON.stringify({ v: 1, id, ok: true, data: { phase: 'stopped' } });
    return Buffer.from(mac('response\n' + body) + ' ' + body);
  };
  const backend = desktopBackend([], { path, transport });
  t.after(() => backend.close());
  await ready.promise;
  await assert.rejects(backend.call('get_status', {}), { reason: 'unavailable' });
  assert.deepEqual(requests, ['hello:\n', 'wait:' + token + '\n', 'wait:' + token + '\n', 'ready:' + token + '\n']);
  assert.ok(buffers.every(buffer => buffer.every(byte => byte === 0)));
  ack.resolve(Buffer.from('ok'));
  await tick();
  assert.deepEqual(await backend.call('get_status', {}), { phase: 'stopped' });
  backend.close();
  await assert.rejects(backend.call('get_status', {}), { reason: 'unavailable' });
});

test('denied and malformed responses never authorize calls or select a demo backend', windows, async t => {
  for (const response of ['denied', 'pending:', 'pending:' + token + '?', secret]) {
    let count = 0;
    const transport = async () => { ++count; return Buffer.from(response); };
    const backend = desktopBackend([], { path, transport });
    t.after(() => backend.close());
    await tick();
    await assert.rejects(backend.call('get_status', {}), { reason: 'unavailable' });
    assert.equal(count, 1);
  }
});
