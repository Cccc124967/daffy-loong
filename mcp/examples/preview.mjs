// Read-only visual example. No live backend, no ticket, no confirmation path.
import { writeFile, readFile } from 'node:fs/promises';
import { createCatalog } from '../catalog.mjs';
import { demoBackend } from '../demo.mjs';

const tools = createCatalog(demoBackend(), new Set(['topology', 'history']));
async function read(name, args = {}) {
  const { structuredContent: result } = await tools.call(name, args);
  if (result?.source !== 'demo') throw new Error('Expected demo response');
  return result;
}
const { revision } = await read('list_wire_boards');
const { items } = await read('list_wire_endpoints', { revision });
const node = id => items.find(x => x.endpoint === id);
const label = id => node(id).region + ' #' + id;
const relays = [
  { kind: 'node', endpoint: 2 },
  { kind: 'pool', strategy: 'fastest', members: [7, 5, 4, 3], unplugged: [5] },
];

function stepCard(s, counterpart) {
  const pool = s.kind === 'pool';
  const exit = s.role === 'exit';
  const fastest = s.strategy === 'fastest';
  const title = exit ? (pool ? '顺延出口' : '固定出口') : (pool ? '顺延中转' : '普通中转');
  const ids = pool ? s.members : [s.endpoint];
  const rows = ids.map((id, index) => {
    const endpoint = node(id);
    const off = s.unplugged.includes(id);
    const changed = counterpart?.members.includes(id) && off !== counterpart.unplugged.includes(id);
    const chosen = s.endpoint === id;
    const score = !pool ? endpoint.protocol.toUpperCase() :
      fastest ? '顺序 ' + (index + 1) : endpoint.delay_ms ? endpoint.delay_ms + ' ms' : '未测';
    const state = off ? '已摘线' : !pool ? (exit ? '固定' : '接入') : chosen ? '获选' : '候选';
    return `<li class="${off ? 'off' : chosen ? 'chosen' : ''}${changed ? ' changed' : ''}"><b>${label(id)}</b><span>${score}</span><small>${state}</small></li>`;
  });
  const fold = counterpart && pool ? `<small>画布上${s.collapsed ? '折叠' : '展开'}</small>` : '';
  return `<article><h3><i>0${s.step}</i>${title}${fold}</h3>
    <p>${pool ? fastest ? '按成员顺序' : '延迟最低优先' : exit ? '停靠在出口槽' : '从本机出发'}</p>
    <ul>${rows.join('')}</ul></article>`;
}

async function proposal(exit) {
  const input = { revision, relays, exit };
  const result = await read('preview_wire_plan', input);
  const fixed = result.exit_kind === 'fixed';
  return `<section class="${fixed ? 'first' : 'second'}">
    <h2>本机 <span>→</span> ${result.resolved_path.map(label).join(' <span>→</span> ')}</h2>
    <div class="cards">${result.steps.map(s => stepCard(s)).join('')}</div>
    <aside><b>为何选择 ${label(result.steps[1].endpoint)}？</b> KR #7 是第一个接线的成员。TW #5 已摘线。
    ${fixed ? '出口固定为 DE #6。' : '出口池中 JP #1 的模拟延迟更低，因此本次由 JP #1 出口。'}</aside>
    <footer>若在桌面确认，将新建线路并从首页线路 #${result.previous_board} 切换到新线路。原线路、常用顺序和手工草稿均保留。不会启动或重载内核。</footer>
    <details><summary>查看试算参数</summary><pre>${JSON.stringify(input, null, 2)}</pre></details>
  </section>`;
}

async function editExample() {
  const input = { revision, board: 1, relays: [relays[0], { ...relays[1], strategy: 'latency' }] };
  const result = await read('preview_wire_edit', input);
  const route = (title, view) => `<h2><em>${title}</em> 本机 <span>→</span> ${view.resolved_path.map(label).join(' <span>→</span> ')}</h2>
    <div class="cards">${view.steps.map(s => stepCard(s)).join('')}</div>`;
  return `<section class="edit">
    <aside><b>线路 #${result.board} · 固定出口 ${label(result.exit_endpoint)} 保持不变</b><br>
      第一跳从 ${label(result.before.steps[0].endpoint)} 换为 ${label(result.steps[0].endpoint)}。顺延池改为延迟最低优先，成员顺序不变，TW #5 仍摘线。</aside>
    ${route('修改前', result.before)}
    ${route('修改后', result)}
    <footer>本例中线路 #${result.board} 另有手工草稿，允许试算，提交会被拦下。处理好草稿后需重新读取线路，再申请桌面确认。确认后原地保存，保留名称、备注和常用顺序。</footer>
    <details><summary>查看试算参数</summary><pre>${JSON.stringify(input, null, 2)}</pre></details>
  </section>`;
}

async function historyExample() {
  const query = { revision, board: 2 };
  const { items: [backup] } = await read('list_wire_history', query);
  if (!backup?.available) throw new Error('Expected a restorable demo backup');
  const input = { ...query, history_id: backup.history_id };
  const result = await read('preview_wire_rollback', input);
  const { before } = result;
  const oldExit = before.steps.at(-1);
  const newExit = result.steps.at(-1);
  const removed = newExit.unplugged.filter(id => !oldExit.unplugged.includes(id));
  if (result.exit_policy !== 'replace' || oldExit.endpoint !== newExit.endpoint ||
      !oldExit.collapsed || newExit.collapsed || !removed.length)
    throw new Error('Expected the demo to compare two different pools with the same winner');
  const time = Number(backup.saved_at_ms);
  const date = new Date(time + 8 * 3600_000).toISOString().slice(0, 16).replace('T', ' ');
  const route = (title, view, other) => `<div>
    <h2><em>${title}</em> 本机 <span>→</span> ${view.resolved_path.map(label).join(' <span>→</span> ')}</h2>
    <div class="cards">${view.steps.map((s, i) => stepCard(s, other.steps[i])).join('')}</div>
  </div>`;
  return `<section class="history">
    <aside>
      <div><b>线路 #${result.board} · 上次${backup.action === 'rollback' ? '回退' : '编辑'}前的备份</b>
      <time datetime="${new Date(time).toISOString()}">${date}（北京时间）</time></div>
      中转从 ${label(before.steps[0].endpoint)} 换成 ${label(result.steps[0].endpoint)}。出口池将展开，${removed.map(label).join('、')} 将摘线，<b>出口仍是 ${label(newExit.endpoint)}</b>。
    </aside>
    <div class="compare">
      ${route('当前接线', before, result)}
      ${route('将恢复', result, before)}
    </div>
    <footer><b>回退前会先备份当前接线。</b>用户在桌面确认后，线路 #${result.board} 才会原地恢复。首页仍选中线路 #${result.previous_board}，不会启动或重载内核。</footer>
    <details><summary>查看历史查询和回退预览参数</summary><pre>list_wire_history
${JSON.stringify(query, null, 2)}

preview_wire_rollback
${JSON.stringify(input, null, 2)}</pre></details>
  </section>`;
}

const html = `<!doctype html>
<html lang="zh-CN"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>接线方案预览 · daffy-loong</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#f3f5f4;color:#182f36;font:15px/1.7 "Segoe UI","Microsoft YaHei",sans-serif}
main{margin:auto;padding:44px 24px;max-width:1000px}header{display:flex;justify-content:space-between;align-items:center;
font:700 13px ui-monospace,monospace;letter-spacing:.12em;color:#44746c}header b{letter-spacing:0;border:1px solid #b8ccc7;padding:8px 12px;border-radius:20px}
h1{font-size:32px;margin:24px 0 2px;letter-spacing:.03em}p{margin:0;color:#5b6f76}
nav{display:inline-flex;flex-wrap:wrap;padding:4px;background:#e1e8e6;border-radius:10px;margin:22px 0}label{padding:7px 18px;border-radius:7px;cursor:pointer;font-weight:bold}
input{position:absolute;opacity:0}#a:checked~nav [for=a],#b:checked~nav [for=b],#c:checked~nav [for=c],#d:checked~nav [for=d]{background:#fff;box-shadow:0 1px 5px #122c3320}
#a:focus-visible~nav [for=a],#b:focus-visible~nav [for=b],#c:focus-visible~nav [for=c],#d:focus-visible~nav [for=d]{outline:2px solid #007962}
#a:checked~section:not(.first),#b:checked~section:not(.second),#c:checked~section:not(.edit),#d:checked~section:not(.history){display:none}
.edit aside{margin-top:0}.edit h2{margin:22px 0 14px}em{font:600 14px "Microsoft YaHei",sans-serif;background:#e1e8e6;color:#425557;border-radius:6px;padding:5px 10px;vertical-align:middle}.cards+h2 em{background:#106851;color:white}
h2{font-size:clamp(16px,2.4vw,24px);margin:0 0 22px;line-height:1.6}h2 span{color:#218770}
.cards{display:grid;gap:30px;grid-template-columns:1fr 1.18fr 1fr;align-items:center}
article{position:relative;border:1px solid #d7dedc;background:#fff;border-radius:16px;padding:18px;box-shadow:0 5px 15px #23303305}
article+article:before{content:"→";position:absolute;top:calc(50% - 20px);left:-27px;color:#228774;font-size:23px}
h3{margin:0;font-size:17px}i{font:600 14px monospace;color:#328c7d;padding-right:10px}article p{font-size:13px}
ul{padding:0;margin:14px 0 0;list-style:none}li{display:flex;align-items:center;gap:6px;margin-top:4px;border-radius:8px;padding:9px 8px;background:#f3f6f7}
li b{font-size:14px}li span{margin-left:auto;font:13px monospace}small{font-weight:600;font-size:12px}
.chosen{background:#d6f4e7;color:#05634d}.off{color:#667479;background:#fff;border:1px dashed #ced6d4}.off b{text-decoration:line-through}
aside,footer{margin-top:24px}aside{padding:15px 18px;border-left:3px solid #348677;background:#e7efec}
footer{color:#465e63}details{margin-top:16px;color:#1b715f}summary{cursor:pointer}pre{padding:15px;border-radius:10px;background:#19383a;color:#ddfff4;overflow:auto}
.history aside{margin:0 0 19px}.history aside div{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:2px 12px;margin-bottom:4px}
time{font-size:14px;color:#465e63;font-variant-numeric:tabular-nums}
.compare{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:24px}
.compare h2{font-size:clamp(16px,2vw,19px);margin-bottom:10px}.compare em{display:inline-block;margin-right:5px}
.compare>div+div em{background:#106851;color:white}.compare .cards{grid-template-columns:1fr;gap:24px}
.compare article{padding:14px 16px}.compare article+article:before{content:"↓";top:-33px;left:calc(50% - 7px)}
.compare h3{display:flex;align-items:center}.compare h3 small{margin-left:auto;padding:2px 8px;border-radius:6px;background:#e7efec;color:#355f56}
.compare article:first-child p{display:none}.compare ul{margin-top:8px}.compare li{padding:7px 10px}
.compare li.off{padding:6px 9px}.changed{color:#89520b;background:#fff1d8;border-color:#d4a466}
.history footer b{color:#106851}
@media(max-width:850px){main{padding:24px 16px}.cards{grid-template-columns:1fr}article+article:before{content:"↓";top:-36px;left:calc(50% - 7px)}header{font-size:11px}}
@media(max-width:760px){.compare{grid-template-columns:1fr}}
@media(max-width:620px){nav{display:grid;grid-template-columns:1fr 1fr}label{font-size:14px;text-align:center;padding:7px 4px}.compare h2{font-size:16px}}
</style>
<main><header>daffy-loong / MCP <b>离线样例 · 未应用</b></header>
<h1>接线方案预览</h1><p>对比历史接线和修改方案，或查看新建线路。本页为只读演示，节点和延迟均为样例。</p>
<input type="radio" name="option" id="d" checked><input type="radio" name="option" id="c"><input type="radio" name="option" id="a"><input type="radio" name="option" id="b">
<nav><label for="d">历史回退</label><label for="c">修改已有线路</label><label for="a">新建 · 固定出口</label><label for="b">新建 · 顺延出口</label></nav>
${await historyExample()}
${await editExample()}
${await proposal({ kind: 'fixed', endpoint: 6 })}
${await proposal({ kind: 'pool', strategy: 'latency', members: [6, 1] })}
</main></html>
`;
const path = new URL('./preview.html', import.meta.url);
if (process.argv.includes('--check')) {
  if (await readFile(path, 'utf8') !== html) throw new Error('Stale preview, regenerate using preview.mjs');
} else {
  await writeFile(path, html);
}
