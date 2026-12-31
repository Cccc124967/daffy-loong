import { createCatalog, grants } from './catalog.mjs';
import { demoBackend } from './demo.mjs';
import { desktopBackend, pipeBackend } from './pipe.mjs';
import { serve } from './rpc.mjs';

function configure([mode, option, ...extra]) {
  const secret = process.env.FC_MCP_SECRET;
  delete process.env.FC_MCP_SECRET;
  if (extra.length || (option !== undefined && !option.startsWith('--allow='))) throw new Error();
  const allow = option === undefined ? [] : option.slice(8).split(',');
  if (allow.some(key => !grants.includes(key))) throw new Error();
  const backend = mode === '--demo' ? demoBackend()
    : mode === '--pipe' ? pipeBackend(secret)
    : mode === '--desktop' ? desktopBackend(allow) : null;
  if (!backend) throw new Error();
  return { catalog: createCatalog(backend, new Set(allow)), backend };
}

let session;
try {
  session = configure(process.argv.slice(2));
} catch {
  process.stderr.write('MCP disabled. Specify --desktop (Windows), --demo or --pipe (Windows + FC_MCP_SECRET) and optionally --allow=' +
    grants.join(',') + '\n');
  process.exitCode = 2;
}
if (session) {
  try {
    await serve(session.catalog);
  } catch {
    process.exitCode = 1;
  } finally {
    session.backend.close?.();
  }
}
