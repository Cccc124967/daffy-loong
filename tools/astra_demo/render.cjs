// Node 20+, Playwright, Edge (or Chromium) and FFmpeg. Captures only #scene.
// node tools/astra_demo/render.cjs --duration 16 --fps 60 --out build/astra_demo/Astra.mp4
// node tools/astra_demo/render.cjs --at 4.2 --out build/astra_demo/portrait.png
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { homedir } = require('node:os');
const { spawn } = require('node:child_process');
const { once } = require('node:events');
const { pathToFileURL } = require('node:url');
const { parseArgs } = require('node:util');

const { values: args } = parseArgs({
  options: Object.fromEntries('in out at start width height duration fps jobs clip'.split(' ').map(k => [k, {type:'string'}]))
});
const clip = args.clip;
const lengths = {off:16, on:16, activate:3.8, deactivate:3.25};
if (clip && !Object.hasOwn(lengths, clip)) throw Error('Expected off, on, activate or deactivate');
const still = args.at !== undefined;
const width = Number(args.width ?? (clip ? 1728 : 1920)), height = Number(args.height ?? 1080);
const fps = Number(args.fps ?? (['off','on'].includes(clip) ? 30 : 60)), duration = Number(args.duration ?? lengths[clip] ?? 16);
const start = Number(args.at ?? args.start ?? 0);
const count = still ? 1 : Math.round(fps * duration);
const jobs = still ? 1 : Number(args.jobs ?? 2);
const input = pathToFileURL(args.in ?? path.join(__dirname, '../../build/astra_demo/index.html'));
input.searchParams.set('capture', '1');
const output = path.resolve(args.out ?? path.join(__dirname, '../../build/astra_demo', still ? 'preview.png' : 'demo.mp4'));

function playwright() {
  const bundled = path.join(homedir(), '.cache/codex-runtimes/codex-primary-runtime/dependencies/node');
  for (const lib of ['playwright', 'playwright-core']) {
    try { return require(require.resolve(lib, {paths: [__dirname, process.cwd(), bundled]})); }
    catch (error) { if (error.code !== 'MODULE_NOT_FOUND') throw error; }
  }
  throw Error('Install playwright or playwright-core to render.');
}

async function openScene(browser) {
  const page = await browser.newPage({ viewport: {width, height}, deviceScaleFactor: 1 });
  let error;
  page.on('pageerror', e => error = e);
  await page.route(/^https?:/, route => route.abort());
  await page.goto(input.href);
  if (error) throw error;
  await page.waitForFunction(() => typeof window.astra?.renderAt === 'function', null, {timeout: 10000});
  await page.evaluate(() => Promise.all([window.astra.ready, document.fonts.ready]).then(() => true));
  return async i => {
    if (error) throw error;
    const data = await page.evaluate(({t, width, height, still, clip}) => {
      const canvas = document.querySelector('#scene');
      window.astra.renderAt(t,clip);
      if (canvas.width !== width || canvas.height !== height)
        throw Error(`Expected ${width}x${height}, got ${canvas.width}x${canvas.height}`);
      const url = canvas.toDataURL(still ? 'image/png' : 'image/jpeg', .99);
      return url.slice(url.indexOf(',') + 1);
    }, {t: start + i / fps, width, height, still, clip});
    if (!data) throw Error('Empty canvas readback');
    return Buffer.from(data, 'base64');
  };
}

async function render() {
  if (![width, height, jobs].every(Number.isInteger) || width < 1 || height < 1 || jobs < 1 || jobs > 8 ||
      ![start, fps, duration, count].every(Number.isFinite) || start < 0 || duration <= 0 || fps <= 0 || count < 1 ||
      (!still && (width % 2 || height % 2))) throw Error('Invalid dimensions, timing or parallelism');
  if (!output.toLowerCase().endsWith(still ? '.png' : '.mp4')) throw Error('Use .png with --at and .mp4 for video');
  fs.mkdirSync(path.dirname(output), {recursive: true});
  const { chromium } = playwright();
  const browser = await chromium.launch({
    headless: true,
    ...(process.env.CHROME_PATH ? {executablePath: process.env.CHROME_PATH} :
        process.platform === 'win32' ? {channel: 'msedge'} : {}),
    args: ['--allow-file-access-from-files', '--disable-background-networking', '--disable-extensions', '--disable-sync']
  });
  let ff;
  try {
    const pages = await Promise.all(Array.from({length: Math.min(count, jobs)}, () => openScene(browser)));
    if (still) {
      fs.writeFileSync(output, await pages[0](0));
      return;
    }
    ff = spawn('ffmpeg', ['-hide_banner', '-loglevel', 'error', '-y',
      '-f', 'image2pipe', '-framerate', String(fps), '-c:v', 'mjpeg', '-i', 'pipe:0',
      '-vf', 'scale=in_color_matrix=bt601:out_color_matrix=bt709:in_range=full:out_range=tv,format=yuv420p',
      '-c:v', 'libx264', '-crf', clip ? '17' : '15', '-preset', clip ? 'fast' : 'veryfast', '-colorspace', 'bt709',
      '-color_primaries', 'bt709', '-color_trc', 'bt709', '-movflags', '+faststart', '-an', output],
      {windowsHide: true, stdio: ['pipe', 'ignore', 'inherit']});
    let failure;
    ff.stdin.on('error', e => failure = e);
    const closed = once(ff, 'close').catch(e => { failure = e; return [-1]; });
    const begin = performance.now();
    // Each tab has at most one pending read. Write in exact temporal order.
    const sample = (tab, i) => tab(i).catch(e => { failure = e; });
    const queue = pages.map(sample);
    for (let i = 0; i < count; i++) {
      const k = i % pages.length;
      const bytes = await queue[k];
      if (failure) throw failure;
      if (i + pages.length < count) queue[k] = sample(pages[k], i + pages.length);
      if (!ff.stdin.write(bytes)) await Promise.race([once(ff.stdin, 'drain'), closed]);
      if ((i + 1) % 60 === 0 || i + 1 === count)
        console.log(`${i + 1}/${count}  ${((performance.now() - begin) / 1000).toFixed(1)} s`);
    }
    ff.stdin.end();
    const [code] = await closed;
    if (failure) throw failure;
    if (code !== 0) throw Error(`FFmpeg exited with ${code}`);
  } finally {
    if (ff && ff.exitCode === null) ff.kill();
    await browser.close();
  }
}

render().then(() => console.log(output), e => { console.error(e); process.exitCode = 1; });
