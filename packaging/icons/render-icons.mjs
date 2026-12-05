#!/usr/bin/env node
// Renders packaging/icons/icon.svg into the raster app icons jpackage needs:
//   icon.png  (1024 px, Linux)
//   icon.icns (macOS, via iconutil: 16 ... 1024 px incl. @2x)
//   icon.ico  (Windows: 16, 24, 32, 48, 64, 128, 256 px, PNG-compressed entries)
//
// Usage (macOS, Google Chrome installed; no npm packages needed):
//   node packaging/icons/render-icons.mjs
// Set CHROME=/path/to/chrome to use another Chromium binary.
// Each size is rendered from the vector source by headless Chrome (DevTools protocol)
// on a transparent background, so small sizes are not downscaled bitmaps.

import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const chrome = process.env.CHROME ?? '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome';

/** Starts headless Chrome and returns a tiny DevTools-protocol client for one page. */
export async function openChrome() {
  const profile = mkdtempSync(join(tmpdir(), 'hatchlock-icons-'));
  const proc = spawn(chrome, [
    '--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check',
    '--hide-scrollbars', '--remote-debugging-port=0', `--user-data-dir=${profile}`, 'about:blank',
  ], { stdio: ['ignore', 'ignore', 'pipe'] });
  const wsUrl = await new Promise((resolve, reject) => {
    let buf = '';
    proc.stderr.on('data', (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) resolve(m[1]);
    });
    proc.on('exit', (code) => reject(new Error(`chrome exited (${code})`)));
  });
  const port = new URL(wsUrl).port;
  const targets = await (await fetch(`http://127.0.0.1:${port}/json/list`)).json();
  const ws = new WebSocket(targets.find((t) => t.type === 'page').webSocketDebuggerUrl);
  await new Promise((r) => ws.addEventListener('open', r, { once: true }));
  let id = 0;
  const pending = new Map();
  const listeners = [];
  ws.addEventListener('message', (e) => {
    const msg = JSON.parse(e.data);
    if (msg.id && pending.has(msg.id)) {
      const { resolve, reject } = pending.get(msg.id);
      pending.delete(msg.id);
      msg.error ? reject(new Error(msg.error.message)) : resolve(msg.result);
    } else if (msg.method) {
      listeners.forEach((l) => l(msg));
    }
  });
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    pending.set(++id, { resolve, reject });
    ws.send(JSON.stringify({ id, method, params }));
  });
  const close = async () => {
    ws.close();
    const exited = new Promise((r) => proc.once('exit', r));
    proc.kill();
    await exited;
    rmSync(profile, { recursive: true, force: true, maxRetries: 5, retryDelay: 200 });
  };
  return { send, close, onEvent: (l) => listeners.push(l) };
}

/** Renders an SVG string to a transparent PNG of size x size pixels. */
export async function renderSvg(cdp, svg, size) {
  await cdp.send('Emulation.setDeviceMetricsOverride', { width: size, height: size, deviceScaleFactor: 1, mobile: false });
  await cdp.send('Emulation.setDefaultBackgroundColorOverride', { color: { r: 0, g: 0, b: 0, a: 0 } });
  const src = 'data:image/svg+xml;base64,' + Buffer.from(svg).toString('base64');
  const html = `<!doctype html><html><body style="margin:0;background:transparent">` +
    `<img id="i" src="${src}" width="${size}" height="${size}" style="display:block"></body></html>`;
  await cdp.send('Page.navigate', { url: 'data:text/html;base64,' + Buffer.from(html).toString('base64') });
  for (let i = 0; i < 100; i++) {
    const { result } = await cdp.send('Runtime.evaluate', { expression: 'document.getElementById("i")?.complete === true' });
    if (result.value) break;
    await new Promise((r) => setTimeout(r, 20));
  }
  const { data } = await cdp.send('Page.captureScreenshot', { format: 'png', clip: { x: 0, y: 0, width: size, height: size, scale: 1 } });
  return Buffer.from(data, 'base64');
}

/** Builds a .ico whose entries are PNG-compressed images (supported since Windows Vista). */
function buildIco(entries) {
  const header = Buffer.alloc(6 + 16 * entries.length);
  header.writeUInt16LE(0, 0);
  header.writeUInt16LE(1, 2);
  header.writeUInt16LE(entries.length, 4);
  let offset = header.length;
  entries.forEach(({ size, png }, i) => {
    const e = 6 + 16 * i;
    header.writeUInt8(size >= 256 ? 0 : size, e);
    header.writeUInt8(size >= 256 ? 0 : size, e + 1);
    header.writeUInt8(0, e + 2);
    header.writeUInt8(0, e + 3);
    header.writeUInt16LE(1, e + 4);
    header.writeUInt16LE(32, e + 6);
    header.writeUInt32LE(png.length, e + 8);
    header.writeUInt32LE(offset, e + 12);
    offset += png.length;
  });
  return Buffer.concat([header, ...entries.map((x) => x.png)]);
}

async function main() {
  const svg = readFileSync(join(here, 'icon.svg'), 'utf8');
  const cdp = await openChrome();
  try {
    await cdp.send('Page.enable');
    const cache = new Map();
    const png = async (size) => {
      if (!cache.has(size)) cache.set(size, await renderSvg(cdp, svg, size));
      return cache.get(size);
    };

    writeFileSync(join(here, 'icon.png'), await png(1024));

    const work = mkdtempSync(join(tmpdir(), 'hatchlock-iconset-'));
    const iconset = join(work, 'icon.iconset');
    mkdirSync(iconset);
    for (const s of [16, 32, 128, 256, 512]) {
      writeFileSync(join(iconset, `icon_${s}x${s}.png`), await png(s));
      writeFileSync(join(iconset, `icon_${s}x${s}@2x.png`), await png(s * 2));
    }
    execFileSync('iconutil', ['-c', 'icns', iconset, '-o', join(here, 'icon.icns')]);
    rmSync(work, { recursive: true, force: true });

    const icoSizes = [16, 24, 32, 48, 64, 128, 256];
    const entries = [];
    for (const size of icoSizes) entries.push({ size, png: await png(size) });
    writeFileSync(join(here, 'icon.ico'), buildIco(entries));
  } finally {
    await cdp.close();
  }
  console.log('wrote icon.png, icon.icns, icon.ico');
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(e);
    process.exit(1);
  });
}
