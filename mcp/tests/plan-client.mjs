import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, unlinkSync, rmdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { child, client } from './client.mjs';

const build = fileURLToPath(new URL('../.build/', import.meta.url));
export const options = { timeout: 12000, skip: process.platform !== 'win32' };

export async function launch(t, restricted = false, edit = false, shareHistory = true) {
  const dir = mkdtempSync(join(build, 'wire-test-'));
  const ini = join(dir, 'FuckingClash', 'preview.ini');
  const file = () => readFileSync(ini, 'utf8');
  const mode = edit ? (shareHistory ? '--edit-test' : '--private-history') : restricted ? '--plan-read-only' : '--plan-test';
  const command = child(t, join(build, 'mock_host.exe'), [mode], { LOCALAPPDATA: dir });
  const key = await command();
  const call = client(t, ['--pipe', '--allow=topology,drafts,edits,history'], { FC_MCP_SECRET: key });
  const archive = join(dir, 'FuckingClash', 'wire-history.v1');
  t.after(() => {
    if (existsSync(archive)) unlinkSync(archive);
    if (existsSync(ini)) unlinkSync(ini);
    if (existsSync(join(dir, 'FuckingClash'))) rmdirSync(join(dir, 'FuckingClash'));
    rmdirSync(dir);
  });
  async function read(tool, args = {}, failure) {
    const reply = await call(tool, args);
    const text = JSON.stringify(reply);
    assert.ok(!text.includes('SECRET-') && !text.includes(key) && !text.includes('AI 线路'));
    assert.ok(reply.result);
    if (failure) {
      assert.equal(reply.result.isError, true);
      assert.equal(reply.result.content[0].text, failure);
      return;
    }
    assert.equal(reply.result.isError, undefined, reply.result.content[0].text);
    assert.equal(reply.result.structuredContent.source, 'desktop');
    assert.equal(reply.result.structuredContent.metrics, 'snapshot');
    return reply.result.structuredContent;
  }
  const { revision } = await read('list_wire_boards');
  return { command, file, read, call, revision, archive, ini };
}
