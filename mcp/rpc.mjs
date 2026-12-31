// MCP over newline-delimited UTF-8. Only the legacy handshake creates state.
const modernVersion = '2026-07-28';
const legacyVersions = ['2025-11-25', '2025-06-18'];
const supportedVersions = [modernVersion, ...legacyVersions];
const serverInfo = { name: 'daffy-loong', version: '0.1.0' };
const capabilities = { tools: {} };
const versionKey = 'io.modelcontextprotocol/protocolVersion';
const clientKey = 'io.modelcontextprotocol/clientInfo';
const capabilitiesKey = 'io.modelcontextprotocol/clientCapabilities';
const serverKey = 'io.modelcontextprotocol/serverInfo';
const lineLimit = 64 * 1024;
const callLimit = 8;

const object = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const requestId = value => typeof value === 'string' || Number.isSafeInteger(value);
const identity = info => object(info) && typeof info.name === 'string' && typeof info.version === 'string';
const invalidRequest = { error: { code: -32600, message: 'Invalid Request' } };
const invalidParams = { error: { code: -32602, message: 'Invalid params' } };
const internalError = { error: { code: -32603, message: 'Internal error' } };
const methodNotFound = { error: { code: -32601, message: 'Method not found' } };
const parseError = { error: { code: -32700, message: 'Parse error' } };

function success(result, modern) {
  if (!modern) return { result };
  return { result: {
    ...result,
    resultType: 'complete',
    _meta: { ...result._meta, [serverKey]: serverInfo },
  } };
}

function validateModern(meta) {
  const version = meta[versionKey];
  if (typeof version !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(version)) return invalidParams;
  if (version !== modernVersion) {
    return { error: {
      code: -32022,
      message: 'Unsupported protocol version',
      data: { supported: supportedVersions, requested: version },
    } };
  }
  if (!object(meta[capabilitiesKey]) || (Object.hasOwn(meta, clientKey) && !identity(meta[clientKey]))) {
    return invalidParams;
  }
}

// Frame bytes before decoding so neither a split UTF-8 character nor an
// oversized, unterminated line can force an unbounded string allocation.
async function* frames(input) {
  const line = Buffer.allocUnsafe(lineLimit + 1); // Allow a final CR before LF.
  let used = 0;
  let overflow = false;
  function finish() {
    if (used && line[used - 1] === 13) --used;
    const frame = overflow || used > lineLimit ? null : line.subarray(0, used);
    used = 0;
    overflow = false;
    return frame;
  }
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    for (let start = 0; start < bytes.length;) {
      const lf = bytes.indexOf(10, start);
      const end = lf < 0 ? bytes.length : lf;
      if (end - start > line.length - used) overflow = true;
      if (!overflow) used += bytes.copy(line, used, start, end);
      if (lf < 0) break;
      yield finish();
      start = lf + 1;
    }
  }
  if (overflow || used) yield finish();
}

export async function serve(catalog, input = process.stdin, output = process.stdout) {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  const active = new Map();
  let legacy = 'new';
  let closed = false;
  let wakeWriter;
  let writes = Promise.resolve();

  function close() {
    if (closed) return;
    closed = true;
    for (const job of active.values()) job.controller.abort();
    wakeWriter?.();
    if (!input.readableEnded) input.destroy?.();
  }

  // One outstanding write. Waiting for the Writable callback also handles
  // backpressure when a single tool result exceeds the stream high-water mark.
  function send(id, body, signal) {
    writes = writes.then(async () => {
      if (closed || signal?.aborted) return;
      let text;
      try {
        text = JSON.stringify({ jsonrpc: '2.0', id, ...body });
      } catch {
        text = JSON.stringify({ jsonrpc: '2.0', id, ...internalError });
      }
      await new Promise(resolve => {
        wakeWriter = resolve;
        output.write(text + '\n', error => {
          if (error) close();
          resolve();
        });
      });
      wakeWriter = undefined;
    }).catch(close);
    return writes;
  }

  function call(id, params, modern) {
    const args = Object.hasOwn(params, 'arguments') ? params.arguments : {};
    if (typeof params.name !== 'string' || !params.name || !object(args)) return send(id, invalidParams);
    if (active.size >= callLimit) return send(id, { error: { code: -32603, message: 'Server busy' } });
    const controller = new AbortController();
    const { signal } = controller;
    async function run() {
      let reply;
      try {
        const result = await catalog.call(params.name, args, signal);
        reply = object(result) && Array.isArray(result.content) ? success(result, modern) : internalError;
      } catch (error) {
        reply = error?.code === -32602 ? invalidParams : internalError;
      }
      if (!signal.aborted) await send(id, reply, signal);
    }
    // Keep cancelled work counted until the implementation actually stops.
    // The reader stays free to receive a cancellation while the tool runs.
    const task = run().catch(close).finally(() => active.delete(id));
    active.set(id, { controller, task });
  }

  function handle(frame) {
    if (!frame) return send(null, invalidRequest);
    let message;
    try {
      message = JSON.parse(decoder.decode(frame));
    } catch {
      return send(null, parseError);
    }
    if (!object(message) || message.jsonrpc !== '2.0' || typeof message.method !== 'string' ||
        !message.method || Object.hasOwn(message, 'result') || Object.hasOwn(message, 'error')) {
      return send(null, invalidRequest);
    }
    const { id, method, params = {} } = message;
    const notification = !Object.hasOwn(message, 'id');
    if (!notification && !requestId(id)) return send(null, invalidRequest);
    if (!object(params) || (Object.hasOwn(params, '_meta') && !object(params._meta))) {
      if (!notification) return send(id, invalidParams);
      return;
    }
    if (notification) {
      if (method === 'notifications/initialized' && legacy === 'waiting') legacy = 'ready';
      if (method === 'notifications/cancelled' && requestId(params.requestId)) {
        active.get(params.requestId)?.controller.abort();
      }
      return;
    }
    if (active.has(id)) return send(id, invalidRequest);

    const meta = params._meta ?? {};
    const modern = method === 'server/discover' ||
      [versionKey, clientKey, capabilitiesKey].some(key => Object.hasOwn(meta, key));
    if (modern) {
      const problem = validateModern(meta);
      if (problem) return send(id, problem);
    }
    if (method === 'initialize' && !modern) {
      if (legacy !== 'new') return send(id, invalidRequest);
      if (typeof params.protocolVersion !== 'string' || !params.protocolVersion ||
          !identity(params.clientInfo) || !object(params.capabilities)) return send(id, invalidParams);
      const protocolVersion = legacyVersions.includes(params.protocolVersion)
        ? params.protocolVersion : legacyVersions[0];
      legacy = 'waiting';
      return send(id, { result: { protocolVersion, capabilities, serverInfo } });
    }
    if (method === 'ping') return send(id, success({}, modern));
    if (method === 'server/discover') return send(id, success({ supportedVersions, capabilities }, true));
    if (method !== 'tools/list' && method !== 'tools/call') return send(id, methodNotFound);
    if (!modern && legacy !== 'ready') return send(id, invalidParams);
    if (method === 'tools/call') return call(id, params, modern);
    if (Object.hasOwn(params, 'cursor')) return send(id, invalidParams);
    try {
      const tools = catalog.list();
      return send(id, Array.isArray(tools) ? success({ tools }, modern) : internalError);
    } catch {
      return send(id, internalError);
    }
  }

  input.on?.('error', close);
  output.on('error', close);
  output.on('close', close);
  try {
    for await (const frame of frames(input)) {
      if (closed) break;
      await handle(frame);
    }
    if (!closed && active.size) {
      // Let short calls finish on normal EOF without keeping an orphaned
      // stdio server alive indefinitely for a stalled backend.
      let timer;
      const grace = new Promise(resolve => { timer = setTimeout(resolve, 1000); });
      await Promise.race([Promise.allSettled([...active.values()].map(job => job.task)), grace]);
      clearTimeout(timer);
    }
  } catch {
    close();
  } finally {
    close();
    await writes;
    input.off?.('error', close);
    output.off('error', close);
    output.off('close', close);
  }
}
