import { readdir, readFile } from 'node:fs/promises';
import { describe, expect, it } from 'vitest';
import { main } from '../src/cli.js';

async function run(target: string) {
  let out = '';
  let err = '';
  const code = await main(['--json', '--no-color', target], {
    stdout: (text) => {
      out += text;
    },
    stderr: (text) => {
      err += text;
    },
    env: {},
    isTTY: false,
  });
  return { code, report: JSON.parse(out) as { verdict: string; score: number; findings: { ruleId: string; file: string; line: number }[] }, err };
}

describe('fixtures', () => {
  it('matches the labeled verdict for every bundled sample', async () => {
    const dirs = (await readdir('fixtures')).sort();
    expect(dirs.length).toBeGreaterThanOrEqual(8);
    for (const dir of dirs) {
      const meta = JSON.parse(await readFile(`fixtures/${dir}/example.json`, 'utf8')) as { expect: string };
      const { code, report } = await run(`fixtures/${dir}`);
      expect(report.verdict, `${dir} findings ${JSON.stringify(report.findings)}`).toBe(meta.expect);
      if (meta.expect === 'SAFE') expect(code).toBe(0);
      if (meta.expect === 'SUSPICIOUS') expect(code).toBe(1);
      if (meta.expect === 'DO NOT INSTALL') expect(code).toBe(2);
      expect(report.score).toBeGreaterThanOrEqual(0);
      expect(report.score).toBeLessThanOrEqual(100);
    }
  });
});
