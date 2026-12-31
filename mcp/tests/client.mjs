import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { once } from 'node:events';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';

export function child(t, binary, args, env = {}) {
  const p = spawn(binary, args, { windowsHide: true, stdio: 'pipe', env: { ...process.env, ...env } });
  let stderr = '';
  p.stderr.on('data', chunk => { stderr += chunk; });
  const exit = once(p, 'close');
  const lines = createInterface({ input: p.stdout, crlfDelay: Infinity })[Symbol.asyncIterator]();
  t.after(async () => {
    if (p.exitCode === null) p.stdin.end();
    const kill = setTimeout(() => p.kill(), 2500);
    const [code] = await exit;
    clearTimeout(kill);
    assert.equal(code, 0);
    assert.equal(stderr, '');
  });
  return async line => {
    if (line !== undefined) p.stdin.write(line + '\n');
    const result = await lines.next();
    assert.equal(result.done, false, 'child ended unexpectedly');
    return result.value;
  };
}

export const meta = {
  'io.modelcontextprotocol/protocolVersion': '2026-07-28',
  'io.modelcontextprotocol/clientInfo': { name: 'offline-tests', version: '1' },
  'io.modelcontextprotocol/clientCapabilities': {},
};
export const rpc = (id, method, params = {}) => JSON.stringify({ id, jsonrpc: '2.0', method, params });
export const server = fileURLToPath(new URL('../server.mjs', import.meta.url));

export function client(t, args, env = {}) {
  const send = child(t, process.execPath, [server, ...args], env);
  let id = 0;
  return async (name, args = {}) => {
    const raw = await send(rpc(++id, 'tools/call', { _meta: meta, name, arguments: args }));
    const result = JSON.parse(raw);
    assert.equal(result.id, id);
    assert.equal(result.jsonrpc, '2.0');
    return result;
  };
}
