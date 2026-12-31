import { createConnection } from 'node:net';
import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { grants, problem, isProposal } from './catalog.mjs';

function exchange(path, line, signal, write, deadline) {
  if (signal.aborted) throw problem(signal.reason);
  return new Promise((resolve, reject) => {
    let sent = false;
    let done = false;
    let bytes = 0;
    const chunks = [];
    const socket = createConnection({ path });
    const abort = () => end(signal.reason);

    function end(reason, result) {
      if (done) return;
      done = true;
      signal.removeEventListener('abort', abort);
      socket.destroy();
      for (const chunk of chunks) chunk.fill(0);
      if (reason) reject(problem(write && sent ? 'unknown_result' : reason));
      else resolve(result);
    }

    signal.addEventListener('abort', abort, { once: true });
    socket.on('error', () => end('disconnected'));
    socket.once('close', () => end('disconnected'));
    socket.once('connect', () => {
      if (done) return;
      if (performance.now() >= deadline) return end('timeout');
      sent = true;
      socket.write(line);
    });
    socket.on('data', chunk => {
      bytes += chunk.length;
      if (bytes > 256 * 1024 + 1) return end('invalid_response');
      const lf = chunk.indexOf(10);
      if (lf !== -1 && lf !== chunk.length - 1) return end('invalid_response');
      chunks.push(chunk);
      if (lf !== -1) end(null, Buffer.concat(chunks, bytes).subarray(0, -1));
    });
  });
}

// One outstanding exchange. The five-second lifetime includes queue time.
// A cancelled waiter is removed immediately and never reaches the desktop.
export function serialCalls(send) {
  const waiting = new Set();
  let active = false;
  function pump() {
    if (active || !waiting.size) return;
    const next = waiting.values().next().value;
    waiting.delete(next);
    active = true;
    next().finally(() => { active = false; pump(); });
  }
  return (tool, args, signal) => new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(problem('cancelled'));
    const deadline = performance.now() + 5000;
    const controller = new AbortController();
    const timer = setTimeout(() => cancel('timeout'), 5000);
    const abort = () => cancel('cancelled');
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', abort);
    };
    function cancel(reason) {
      if (waiting.delete(run)) {
        cleanup();
        reject(problem(reason));
      } else controller.abort(reason);
    }
    async function run() {
      try {
        if (performance.now() >= deadline) throw problem('timeout');
        resolve(await send(tool, args, controller.signal, deadline));
      } catch (error) {
        reject(error);
      } finally {
        cleanup();
      }
    }
    signal?.addEventListener('abort', abort, { once: true });
    waiting.add(run);
    pump();
  });
}

export function pipeBackend(secret, transport = exchange) {
  if (process.platform !== 'win32' || !/^[0-9a-f]{64}$/.test(secret ?? '')) throw problem('unavailable');
  const key = Buffer.from(secret, 'hex');
  const mac = (prefix, data = '') => createHmac('sha256', key).update(prefix).update(data).digest('hex');
  const path = '\\\\.\\pipe\\FuckingClash.MCP.' + mac('FuckingClash.MCP.v1').slice(0, 32);
  async function send(tool, args, signal, deadline) {
    const id = randomBytes(16).toString('hex');
    const json = JSON.stringify({ v: 1, id, tool, args });
    const line = mac('request\n', json) + ' ' + json + '\n';
    if (Buffer.byteLength(line) > 65537) throw problem('invalid_arguments');
    const write = isProposal(tool);
    const raw = await transport(path, line, signal, write, deadline);
    let result;
    try {
      const body = raw.subarray(65);
      const expected = Buffer.from(mac('response\n', body));
      if (raw[64] !== 32 || !timingSafeEqual(expected, raw.subarray(0, 64))) throw problem();
      result = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(body));
      if (result?.v !== 1 || result.id !== id || typeof result.ok !== 'boolean') throw problem();
    } catch {
      throw problem(write ? 'unknown_result' : 'invalid_response');
    }
    if (!result.ok) throw problem(result.error);
    return result.data;
  }
  return { call: serialCalls(send), close() { key.fill(0); } };
}

// Discovery and the stdio handshake must not wait for the desktop user.
// Only retry initial discovery. A rejected or lost ticket cannot silently
// attach this stdio process to a different desktop session.
const rendezvous = '\\\\.\\pipe\\FuckingClash.MCP.Pair.v1';
export function desktopBackend(allow, { path = rendezvous, transport = exchange } = {}) {
  const requested = new Set(allow);
  if ((path !== rendezvous && path !== rendezvous + '.Test') ||
      process.platform !== 'win32' || requested.size !== allow.length ||
      allow.some(key => !grants.includes(key)) ||
      (!requested.has('topology') && ['drafts', 'edits', 'history'].some(key => requested.has(key)))) {
    throw problem('unavailable');
  }
  const lifetime = new AbortController();
  const signal = lifetime.signal;
  const limit = setTimeout(() => lifetime.abort('timeout'), 120000);
  let current;

  async function request(line) {
    const deadline = performance.now() + 5000;
    const timer = setTimeout(() => lifetime.abort('timeout'), 5000);
    try {
      const response = await transport(path, line + '\n', signal, false, deadline);
      try {
        if (signal.aborted || response.length > 64) throw problem('unavailable');
        return response.toString('utf8');
      } finally {
        response.fill(0);
      }
    } finally {
      clearTimeout(timer);
    }
  }

  async function pair() {
    let hello;
    while (!signal.aborted) {
      try {
        hello = await request('hello:' + allow.join(','));
        break;
      } catch (error) {
        if (error?.reason !== 'disconnected') throw error;
        await delay(500, undefined, { signal });
      }
    }
    if (!/^pending:[0-9a-f]{32}$/.test(hello)) return;
    const token = hello.slice(8);
    while (!signal.aborted) {
      await delay(350, undefined, { signal });
      const response = await request('wait:' + token);
      if (response === 'pending') continue;
      const backend = pipeBackend(response, transport);
      try {
        if (await request('ready:' + token) === 'ok' && !signal.aborted) current = backend;
      } finally {
        if (!current) backend.close();
      }
      return;
    }
  }
  pair().catch(() => { /* Fail closed without exposing peer data on stderr. */ })
    .finally(() => clearTimeout(limit));
  return {
    async call(...args) {
      if (!current) throw problem('unavailable');
      return current.call(...args);
    },
    close() {
      lifetime.abort('cancelled');
      current?.close();
      current = undefined;
    },
  };
}
