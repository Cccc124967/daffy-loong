import assert from 'node:assert/strict';
import test from 'node:test';
import { createCatalog, grants } from '../catalog.mjs';
import { demoBackend } from '../demo.mjs';

const demo = (...permissions) => createCatalog(demoBackend(), new Set(permissions));
const names = catalog => catalog.list().map(tool => tool.name).sort();
const base = ['get_core_versions', 'get_status'];
const propose = 'propose_core_update';
const status = 'get_proposal_status';

async function read(catalog, name, args = {}) {
  const reply = await catalog.call(name, args);
  assert.deepEqual(reply.content, [{ type: 'text', text: JSON.stringify(reply.structuredContent) }]);
  return reply.structuredContent;
}

async function error(catalog, name, args, reason, signal) {
  assert.deepEqual(await catalog.call(name, args, signal), {
    isError: true, content: [{ type: 'text', text: reason }],
  });
}

test('default tools are read-only and guessing a hidden name never reaches the backend', async () => {
  let calls = 0;
  const catalog = createCatalog({ call() { ++calls; } }, new Set());
  assert.deepEqual(names(catalog), base);
  assert.ok(catalog.list().every(t => t.annotations.readOnlyHint && t.annotations.idempotentHint));
  for (const name of ['get_traffic', 'get_conflicts', 'list_nodes', propose, status,
    'list_wire_boards', 'get_wire_board', 'list_wire_endpoints', 'list_wire_candidates',
    'preview_wire_plan', 'propose_wire_plan', 'get_wire_plan_status',
    'preview_wire_edit', 'propose_wire_edit', 'get_wire_edit_status',
    'list_wire_history', 'preview_wire_rollback', 'propose_wire_rollback', 'get_wire_rollback_status',
    'approve_core_update', 'start_core', '__proto__', 'constructor', 'toString']) {
    await assert.rejects(catalog.call(name, {}), { code: -32602 });
  }
  assert.equal(calls, 0);
  assert.equal((await read(demo(), 'get_status')).source, 'demo');
});

test('each grant adds only its own tools, and updates grant no approval or execution tool', () => {
  const extras = {
    topology: ['list_wire_boards', 'get_wire_board', 'list_wire_candidates', 'list_wire_endpoints', 'preview_wire_plan', 'preview_wire_edit'],
    drafts: [], edits: [], history: [],
    traffic: ['get_traffic'], conflicts: ['get_conflicts'],
    config: ['get_config_summary', 'list_nodes', 'list_routes'], updates: [propose, status],
  };
  assert.deepEqual([...grants].sort(), Object.keys(extras).sort());
  for (const [grant, extra] of Object.entries(extras)) {
    const catalog = demo(grant);
    assert.deepEqual(names(catalog), [...base, ...extra].sort());
    for (const tool of catalog.list()) {
      assert.equal(tool.annotations.readOnlyHint, tool.name !== propose);
      assert.equal(tool.annotations.idempotentHint, tool.name !== propose);
      assert.equal(tool.inputSchema.additionalProperties, false);
    }
  }
});

test('only approved fields survive in both reply formats, including nested list items', async () => {
  const item = { index: 1, protocol: 'ss', udp: true };
  const page = { revision: '9', total: 1, offset: 0 };
  const backend = { call: () => ({
    ...page, source: 'demo', yaml: 'private', secret: 'private',
    items: [{ ...item, name: 'private', host: 'private', password: 'private', url: 'private' }],
  }) };
  const catalog = createCatalog(backend, new Set(['config']));
  assert.deepEqual(await read(catalog, 'list_nodes'), { source: 'desktop', ...page, items: [item] });
  for (const items of [[{ ...item, protocol: 'private' }], [{ ...item, udp: 1 }], Array(101).fill(item)]) {
    backend.call = () => ({ ...page, items });
    await error(catalog, 'list_nodes', {}, 'invalid_response');
  }
});

test('backend errors expose only allowlisted reasons', async () => {
  for (const [reason, expected] of [['busy', 'busy'], ['private-token', 'unavailable'], [undefined, 'unavailable']]) {
    const catalog = createCatalog({ call() {
      throw Object.assign(new Error('private-message'), { reason, path: 'private-path' });
    } }, new Set());
    await error(catalog, 'get_status', {}, expected);
  }
});

test('extra keys, bad types, pagination bounds and invalid proposal fields fail before dispatch', async () => {
  let calls = 0;
  const catalog = createCatalog({ call() { ++calls; } }, new Set(grants));
  const invalid = (name, args) => error(catalog, name, args, 'invalid_arguments');
  for (const args of [null, [], 'text', { raw: true }, { ['__proto__']: {} }])
    await invalid('get_status', args);
  for (const name of ['list_nodes', 'list_routes']) {
    for (const args of [{ offset: -1 }, { offset: 1_000_001 }, { offset: 0.5 }, { limit: 0 },
      { limit: 101 }, { limit: '1' }, { limit: true }, { offset: 0, limit: 1, token: 'private' }])
      await invalid(name, args);
  }
  for (const revision of [null, 12, '', '01', '-1', '+1', ' 1', '1e2', '18446744073709551616'])
    await invalid(propose, { action: 'check', revision });
  for (const args of [{ action: 'install' }, { revision: '12' }, { action: 'start', revision: '12' },
    { action: 'check', revision: '12', approved: true }]) await invalid(propose, args);
  for (const ticket of ['A'.repeat(32), 'f'.repeat(31), '0'.repeat(33), null])
    await invalid(status, { ticket });
  assert.equal(calls, 0);
});

test('pagination preserves revision, total and one-based indexes across pages', async () => {
  const catalog = demo('config');
  const config = await read(catalog, 'get_config_summary');
  for (const [name, total] of [['list_nodes', config.nodes], ['list_routes', config.routes]]) {
    const all = await read(catalog, name);
    assert.equal(all.offset, 0);
    assert.equal(all.revision, config.revision);
    assert.equal(all.total, total);
    const pages = [];
    for (let offset = 0; offset < total; ++offset) {
      const page = await read(catalog, name, { offset, limit: 1 });
      assert.deepEqual(page, { ...all, offset, items: [all.items[offset]] });
      assert.equal(page.items[0].index, offset + 1);
      pages.push(...page.items);
    }
    assert.deepEqual(pages, all.items);
    assert.deepEqual(await read(catalog, name, { offset: 1_000_000, limit: 100 }),
      { ...all, offset: 1_000_000, items: [] });
  }
});

test('demo proposals are revision-bound, cancellable and scoped to a single connection', async () => {
  const catalog = demo('updates');
  const versions = await read(catalog, 'get_core_versions');
  const args = { action: 'download', revision: versions.revision };
  for (const revision of ['0', '18446744073709551615'])
    await error(catalog, propose, { ...args, revision }, 'stale');
  await error(catalog, propose, { ...args, action: 'install' }, 'not_ready');
  await error(catalog, propose, args, 'cancelled', AbortSignal.abort());
  const pending = await read(catalog, propose, args);
  assert.match(pending.ticket, /^[0-9a-f]{32}$/);
  assert.equal(pending.state, 'pending');
  assert.equal(pending.target, versions.latest);
  const query = { ticket: pending.ticket };
  await error(catalog, propose, args, 'busy');
  await error(demo('updates'), status, query, 'not_found');
  assert.deepEqual(await read(catalog, status, query), pending);
  assert.deepEqual(await read(catalog, 'get_core_versions'), versions);
});

test('a proposal expires exactly at two minutes without submitting an update', async t => {
  let now = 100;
  t.mock.method(performance, 'now', () => now);
  const catalog = demo('updates');
  const { revision, previous } = await read(catalog, 'get_core_versions');
  const { ticket } = await read(catalog, propose, { action: 'check', revision });
  now += 119_999;
  assert.equal((await read(catalog, status, { ticket })).state, 'pending');
  ++now;
  assert.equal((await read(catalog, status, { ticket })).state, 'expired');
  const retry = await read(catalog, propose, { action: 'rollback', revision });
  assert.equal(retry.target, previous);
  assert.equal(retry.state, 'pending');
  await error(catalog, status, { ticket }, 'not_found');
});
