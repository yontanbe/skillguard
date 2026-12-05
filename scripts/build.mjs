import { build } from 'esbuild';
import { chmod, mkdir, readdir, readFile, stat, writeFile } from 'node:fs/promises';
import path from 'node:path';

await mkdir('dist', { recursive: true });
await mkdir('site', { recursive: true });

await build({
  entryPoints: ['src/cli.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: 'dist/cli.js',
  target: 'node20',
  banner: { js: '#!/usr/bin/env node' },
  legalComments: 'none',
});
await chmod('dist/cli.js', 0o755);

await build({
  entryPoints: ['src/index.ts'],
  bundle: true,
  platform: 'node',
  format: 'esm',
  outfile: 'dist/index.js',
  target: 'node20',
  legalComments: 'none',
});

await build({
  entryPoints: ['src/browser.ts'],
  bundle: true,
  platform: 'browser',
  format: 'iife',
  globalName: 'Skillguard',
  outfile: 'site/scanner.js',
  target: 'es2022',
  minify: true,
  legalComments: 'none',
});

const examples = [];
const fixtureRoot = 'fixtures';
for (const dir of (await readdir(fixtureRoot)).sort()) {
  const full = path.join(fixtureRoot, dir);
  if (!(await stat(full)).isDirectory()) continue;
  const meta = JSON.parse(await readFile(path.join(full, 'example.json'), 'utf8'));
  const files = [];
  await walk(full, full, files);
  examples.push({ id: dir, ...meta, files });
}
await writeFile('site/examples.js', `window.SKILLGUARD_EXAMPLES = ${JSON.stringify(examples)};\n`);

async function walk(dir, root, out) {
  for (const name of (await readdir(dir)).sort()) {
    if (name === 'example.json' || name === 'node_modules' || name === '.git') continue;
    const abs = path.join(dir, name);
    const rel = path.relative(root, abs).split(path.sep).join('/');
    const info = await stat(abs);
    if (info.isDirectory()) {
      await walk(abs, root, out);
      continue;
    }
    const data = await readFile(abs);
    const binary = data.includes(0);
    out.push({
      path: rel,
      text: binary ? null : data.toString('utf8'),
      binary,
      headerHex: data.subarray(0, 16).toString('hex'),
      size: data.length,
    });
  }
}
