import { randomBytes } from 'node:crypto';
import { problem } from './catalog.mjs';
import { boardDemo, planDemo } from './board-demo.mjs';

// All examples are synthetic. This backend has no submit or approve path.
export function demoBackend() {
  const plan = planDemo();
  const versions = {
    revision: '12', current: 'v1.2.3', previous: 'v1.2.2', latest: 'v1.2.4', downloaded: '',
    busy: false, automatic: false, can_check: true, can_download: true, can_install: false, can_rollback: true,
  };
  const nodes = ['socks5', 'ss', 'trojan'].map((protocol, i) => ({ index: i + 1, protocol, udp: i !== 0 }));
  const routes = [{ index: 1, hops: 2 }];
  let pending;
  let deadline;
  return {
    demo: true,
    async call(tool, args, signal) {
      if (signal?.aborted) throw problem('cancelled');
      if (pending && performance.now() >= deadline) pending.state = 'expired';
      switch (tool) {
        case 'preview_wire_plan':
        case 'preview_wire_edit':
        case 'propose_wire_edit':
        case 'get_wire_edit_status':
        case 'preview_wire_rollback':
        case 'propose_wire_rollback':
        case 'get_wire_rollback_status':
        case 'propose_wire_plan':
        case 'get_wire_plan_status':
          return plan(tool, args);
        case 'list_wire_boards':
        case 'list_wire_history':
        case 'get_wire_board':
        case 'list_wire_candidates':
        case 'list_wire_endpoints':
          return boardDemo(tool, args);
        case 'get_status':
          return { phase: 'running', tun: 'off', protection_mode: false, applied_revision: '5', running_version: 'v1.2.2' };
        case 'get_core_versions': return versions;
        case 'get_traffic':
          return { scope: 'core', available: true, down_bytes: '123456789', up_bytes: '98304', connections: 7 };
        case 'get_conflicts':
          return { source_report: 'observed', decision: 'warn', notices: 0, warnings: 1, blocked: 0 };
        case 'get_config_summary':
          return { revision: '5', mode: 'rule', ipv6: false, allow_lan: false, dns_enabled: true,
            nodes: nodes.length, routes: routes.length, groups: 2, rules: 33 };
        case 'list_nodes':
        case 'list_routes': {
          const items = tool === 'list_nodes' ? nodes : routes;
          const { offset = 0, limit = 25 } = args;
          return { revision: '5', offset, total: items.length, items: items.slice(offset, offset + limit) };
        }
        case 'propose_core_update': {
          if (args.revision !== versions.revision) throw problem('stale');
          if (pending?.state === 'pending') throw problem('busy');
          if (!versions['can_' + args.action]) throw problem('not_ready');
          const target = { check: '', download: versions.latest, rollback: versions.previous }[args.action];
          deadline = performance.now() + 120_000;
          const policy = { check: 'check_only', download: 'latest_at_download', rollback: 'previous_install' };
          pending = { ...args, target, target_policy: policy[args.action], current: versions.current,
            ticket: randomBytes(16).toString('hex'), state: 'pending' };
          return pending;
        }
        case 'get_proposal_status':
          if (pending?.ticket !== args.ticket) throw problem('not_found');
          return pending;
        default: throw problem('forbidden');
      }
    },
  };
}
