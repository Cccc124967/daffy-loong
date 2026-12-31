import assert from 'node:assert/strict';
import test from 'node:test';
import { createCatalog } from '../catalog.mjs';
import { demoBackend } from '../demo.mjs';
import { client } from './client.mjs';

const boards = 'list_wire_boards';
const details = 'get_wire_board';
const members = 'list_wire_candidates';
const nodes = 'list_wire_endpoints';

test('external demo client can reconstruct each board, including a broken edit and tied candidates', async t => {
  const call = client(t, ['--demo', '--allow=topology']);
  const read = async (name, args) => {
    const { result } = await call(name, args);
    assert.ok(!result.isError, result.content[0].text);
    const data = result.structuredContent;
    assert.equal(data.source, 'demo');
    assert.equal(data.view, 'home_preview');
    assert.equal(data.metrics, 'simulated');
    assert.deepEqual(JSON.parse(result.content[0].text), data);
    return data;
  };
  const first = await read(boards, { limit: 2 });
  const { revision } = first;
  assert.equal(first.active_board, 1);
  assert.equal(first.draft_open, true);
  const catalog = (await read(nodes, { revision })).items;
  const all = [...first.items, ...(await read(boards, { revision, offset: 2 })).items];
  assert.equal(all.length, first.total);
  assert.equal(first.endpoints, catalog.length);
  assert.equal(all.filter(item => item.kind === 'single').length, catalog.length);
  for (const b of all) {
    const args = { revision, board: b.board };
    const data = await read(details, args);
    assert.deepEqual(data.summary, b);
    const { items, resolved_path: path } = data;
    assert.equal(items.length, b.steps);
    assert.equal(items[b.exit_step - 1].endpoint, b.exit_endpoint);
    if (b.kind === 'draft') {
      assert.equal(b.editing_board, first.active_board);
      assert.deepEqual(data.issues, ['disconnected']);
      assert.deepEqual(path, []);
      assert.equal(items[1].upstream, -1);
      assert.equal(items[0].downstream, -1);
    } else {
      assert.ok(items.every(row => row.from_device && row.to_exit));
      assert.deepEqual(path, items.map(row => row.endpoint));
    }
    for (const s of items) {
      assert.ok(catalog.some(e => e.endpoint === s.endpoint));
      if (s.kind !== 'pool') continue;
      const query = { ...args, step: s.step, limit: 2 };
      const page = await read(members, query);
      const rows = [...page.items, ...(await read(members, { ...query, offset: 2 })).items];
      assert.equal(page.winner, s.endpoint);
      const byDelay = s.strategy === 'latency';
      assert.deepEqual(rows.map(m => m.rank), byDelay ? [3, 0, 1, 2] : [1, 0, 2, 3]);
      assert.equal(rows.filter(m => m.in_path).length, Number(b.complete));
      assert.equal(rows[1].linked, false);
      assert.equal(rows[byDelay ? 2 : 0].selected, true);
      assert.equal(rows[3].selected, false);
      assert.ok(rows.every(e => e.speed_mbps === null && !e.retired));
      if (byDelay) assert.equal(rows[2].delay_ms, rows[3].delay_ms);
    }
  }
  assert.equal((await call('get_config_summary')).error.code, -32602);
  assert.equal((await call('set_exit', { board: 1 })).error.code, -32602);
});

test('board inputs are bounded, versioned, read-only and independent of profile access', async () => {
  const catalog = createCatalog(demoBackend(), new Set(['topology']));
  const config = createCatalog(demoBackend(), new Set(['config']));
  const { revision } = (await catalog.call(boards, {})).structuredContent;
  const request = { revision, board: 0 };
  async function fails(tool, args, reason = 'invalid_arguments') {
    const reply = await catalog.call(tool, args);
    assert.equal(reply.isError, true);
    assert.equal(reply.content[0].text, reason);
  }
  for (const name of [boards, details, members, nodes]) {
    await assert.rejects(config.call(name, {}), { code: -32602 });
    assert.equal(catalog.list().find(t => t.name === name).annotations.readOnlyHint, true);
  }
  for (const args of [{}, { board: 0 }, { revision }, { revision, board: '0' },
    { ...request, offset: -1 }, { ...request, limit: 101 }, { revision, board: 1_000_001 },
    { ...request, name: 'private' }, { ...request, apply: true }]) await fails(details, args);
  for (const step of [undefined, 0, -1, null, '1', 1.5, 1_000_001]) await fails(members, { ...request, step });
  await fails(members, { ...request, step: 1 }, 'not_found');
  await fails(details, { ...request, board: 5000 }, 'not_found');
  await fails(details, { ...request, revision: '0' }, 'stale');
  await fails(boards, { revision: '0' }, 'stale');
  await fails(boards, { revision: '09' });
  await fails(nodes, {});
  await fails(nodes, { ...request });
});

test('candidate and catalog outputs cannot carry names, keys, URLs or arbitrary protocol text', async () => {
  const original = demoBackend();
  let corrupt = {};
  const backend = {
    async call(name, args) {
      const response = await original.call(name, args);
      return { ...response, note: 'SECRET-NOTE', items: response.items.map(row => ({
        ...row, id: 'SECRET-ID', server: 'SECRET-HOST', name: 'SECRET-NAME', options: { sni: 'SECRET-SNI' },
        url: 'SECRET-URL', ...corrupt,
      })) };
    },
  };
  const catalog = createCatalog(backend, new Set(['topology']));
  for (const [name, args] of [[nodes, { revision: '7' }], [members, { revision: '7', board: 1, step: 2 }]]) {
    corrupt = {};
    const good = await catalog.call(name, args);
    assert.ok(good.structuredContent.items.length);
    assert.ok(!JSON.stringify(good).includes('SECRET'));
    for (corrupt of [{ protocol: 'SECRET-PROTOCOL' }, { speed_mbps: 100 }]) {
      const bad = await catalog.call(name, args);
      assert.equal(bad.content[0].text, 'invalid_response');
      assert.ok(!JSON.stringify(bad).includes('SECRET'));
    }
  }
});
