import { spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { extname, join, normalize } from 'node:path';
import { chromium } from 'playwright-core';

await mkdir('docs', { recursive: true });

const cli = spawnSync(process.execPath, ['dist/cli.js', '--color', 'fixtures/demo-pdf-improved'], { encoding: 'utf8' });
if (cli.status !== 2) {
  throw new Error(`CLI demo exit ${cli.status}\n${cli.stdout}\n${cli.stderr}`);
}
await writeFile('site/terminal.html', terminalHtml(ansiToHtml(cli.stdout)));

const root = join(process.cwd(), 'site');
const types = { '.html': 'text/html', '.css': 'text/css', '.js': 'text/javascript', '.svg': 'image/svg+xml' };
const server = createServer(async (req, res) => {
  const url = new URL(req.url ?? '/', 'http://127.0.0.1');
  const rel = url.pathname === '/' ? '/index.html' : url.pathname;
  const file = normalize(join(root, rel));
  if (!file.startsWith(root)) {
    res.writeHead(403);
    res.end();
    return;
  }
  try {
    const body = await readFile(file);
    res.writeHead(200, { 'content-type': types[extname(file)] || 'application/octet-stream' });
    res.end(body);
  } catch {
    res.writeHead(404);
    res.end('missing');
  }
});
await new Promise((resolve) => server.listen(8765, '127.0.0.1', resolve));

const browser = await chromium.launch({
  executablePath: '/usr/bin/google-chrome',
  headless: true,
});
const errors = [];
try {
  const page = await browser.newPage({ viewport: { width: 1440, height: 1200 }, deviceScaleFactor: 1 });
  page.on('pageerror', (error) => errors.push(String(error)));
  await page.goto('http://127.0.0.1:8765/', { waitUntil: 'networkidle' });
  await page.waitForSelector('.verdict-word');
  const initial = await page.locator('.verdict-word').innerText();
  if (!/do not install/i.test(initial)) throw new Error(`Expected Do not install, saw ${initial}`);
  const docTitle = await page.locator('.pane-doc h1').innerText();
  if (!/PDF Improved/.test(docTitle)) throw new Error(`README title was ${docTitle}`);
  await page.locator('.split').screenshot({ path: 'docs/site-split.png' });
  await page.screenshot({ path: 'docs/site.png', fullPage: true });

  await page.selectOption('#example', 'benign-release-notes');
  await page.waitForFunction(() => /safe/i.test(document.querySelector('.verdict-word')?.textContent || ''));
  const safeScore = await page.locator('.score-num').innerText();
  if (!safeScore.trim().startsWith('0')) throw new Error(`Benign score was ${safeScore}`);

  await page.selectOption('#example', 'fake-typosquat');
  await page.waitForFunction(() => /suspicious/i.test(document.querySelector('.verdict-word')?.textContent || ''));

  await page.selectOption('#example', 'demo-pdf-improved');
  await page.waitForFunction(() => /do not install/i.test(document.querySelector('.verdict-word')?.textContent || ''));

  await page.setViewportSize({ width: 390, height: 844 });
  await page.screenshot({ path: 'docs/site-mobile.png', fullPage: true });

  await page.setViewportSize({ width: 1440, height: 900 });
  await page.fill('#url', 'https://github.com/anthropics/skills/tree/main/skills/pdf');
  await page.click('#scan-url');
  await page.waitForFunction(() => {
    const word = document.querySelector('.verdict-word')?.textContent || '';
    const body = document.body.innerText;
    return /safe/i.test(word) || /rate limit/i.test(body) || /GitHub returned/i.test(body);
  }, null, { timeout: 45000 });
  const live = await page.locator('.verdict-word').innerText();
  console.log('live browser verdict:', live);

  const frames = join(process.cwd(), 'docs', 'frames');
  await mkdir(frames, { recursive: true });
  await page.setViewportSize({ width: 1200, height: 760 });
  await page.goto('http://127.0.0.1:8765/', { waitUntil: 'networkidle' });
  await page.waitForSelector('.verdict-word');
  let frame = 0;
  const shoot = async (count) => {
    for (let i = 0; i < count; i += 1) {
      await page.screenshot({ path: join(frames, `f${String(frame).padStart(3, '0')}.png`) });
      frame += 1;
      await page.waitForTimeout(120);
    }
  };
  await shoot(6);
  await page.selectOption('#example', 'benign-release-notes');
  await page.waitForFunction(() => /safe/i.test(document.querySelector('.verdict-word')?.textContent || ''));
  await shoot(8);
  await page.selectOption('#example', 'demo-pdf-improved');
  await page.waitForFunction(() => /do not install/i.test(document.querySelector('.verdict-word')?.textContent || ''));
  await shoot(8);
  spawnSync('ffmpeg', [
    '-y', '-framerate', '8', '-i', join(frames, 'f%03d.png'),
    '-vf', 'scale=1000:-1:flags=lanczos,split[s0][s1];[s0]palettegen=max_colors=64[p];[s1][p]paletteuse',
    'docs/demo.gif',
  ], { stdio: 'inherit' });

  const term = await browser.newPage({ viewport: { width: 1100, height: 760 }, deviceScaleFactor: 1 });
  await term.goto('http://127.0.0.1:8765/terminal.html', { waitUntil: 'networkidle' });
  await term.locator('.window').screenshot({ path: 'docs/cli.png' });

  if (errors.length) throw new Error(errors.join('\n'));
  console.log('captured docs/site.png docs/site-split.png docs/site-mobile.png docs/cli.png docs/demo.gif');
  console.log('checks: demo DO NOT INSTALL, benign score 0, typosquat SUSPICIOUS, live', live);
} finally {
  await browser.close();
  await new Promise((resolve) => server.close(resolve));
}

function ansiToHtml(text) {
  const open = { bold: false, dim: false, color: '' };
  let html = '';
  const parts = text.split(/\x1b\[([0-9;]*)m/);
  html += span(parts[0] ?? '');
  for (let i = 1; i < parts.length; i += 2) {
    const code = parts[i] || '0';
    for (const bit of code.split(';')) {
      if (bit === '0' || bit === '') {
        open.bold = false;
        open.dim = false;
        open.color = '';
      } else if (bit === '1') open.bold = true;
      else if (bit === '2') open.dim = true;
      else if (bit === '31') open.color = 'red';
      else if (bit === '32') open.color = 'green';
      else if (bit === '33') open.color = 'yellow';
      else if (bit === '36') open.color = 'cyan';
    }
    html += span(parts[i + 1] ?? '');
  }
  return html;

  function span(chunk) {
    if (!chunk) return '';
    const classes = [open.bold ? 'b' : '', open.dim ? 'd' : '', open.color].filter(Boolean).join(' ');
    const body = chunk.replace(/&/g, '&amp;').replace(/</g, '&lt;');
    return classes ? `<span class="${classes}">${body}</span>` : body;
  }
}

function terminalHtml(body) {
  return `<!doctype html>
<meta charset="utf-8">
<style>
  body { margin: 0; background: #d9d0c2; font-family: "IBM Plex Mono", ui-monospace, monospace; }
  .window { width: 980px; margin: 28px; background: #1b1714; color: #f3ecdf; border-radius: 14px; overflow: hidden; box-shadow: 0 20px 50px rgba(0,0,0,.25); }
  .bar { display: flex; gap: 6px; padding: 12px 14px; background: #2a2420; }
  .bar i { width: 10px; height: 10px; border-radius: 50%; display: block; background: #6a5c52; }
  pre { margin: 0; padding: 8px 18px 22px; white-space: pre-wrap; font: 14px/1.45 ui-monospace, monospace; }
  .b { font-weight: 700; } .d { opacity: .62; } .red { color: #ff6b6b; } .green { color: #7dcea0; } .yellow { color: #f0c674; } .cyan { color: #8fd4e2; }
</style>
<link href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono&display=swap" rel="stylesheet">
<div class="window"><div class="bar"><i></i><i></i><i></i></div><pre>${body}</pre></div>`;
}
