import { describe, expect, it } from 'vitest';
import { parseArgs } from '../src/args.js';
import { main } from '../src/cli.js';
import { exitCodeFor } from '../src/exit-code.js';

function capture() {
  let out = '';
  let err = '';
  return {
    io: {
      stdout: (text: string) => {
        out += text;
      },
      stderr: (text: string) => {
        err += text;
      },
      env: {},
      isTTY: false,
    },
    read: () => ({ out, err }),
  };
}

describe('args and exit codes', () => {
  it('parses fail-on and json', () => {
    expect(parseArgs(['--json', '--fail-on', 'critical', 'https://github.com/acme/widget'])).toMatchObject({
      json: true,
      failOn: 'critical',
      target: 'https://github.com/acme/widget',
    });
    expect(parseArgs(['--fail-on=never', '.']).failOn).toBe('never');
  });

  it('rejects unknown flags and extra targets', () => {
    expect(() => parseArgs(['--nope'])).toThrow(/Unknown option/);
    expect(() => parseArgs(['a', 'b'])).toThrow(/one GitHub URL/);
  });

  it('uses 0, 1, and 2 for the three verdicts', () => {
    expect(exitCodeFor('SAFE', 'suspicious')).toBe(0);
    expect(exitCodeFor('SUSPICIOUS', 'suspicious')).toBe(1);
    expect(exitCodeFor('SUSPICIOUS', 'critical')).toBe(0);
    expect(exitCodeFor('DO NOT INSTALL', 'critical')).toBe(2);
    expect(exitCodeFor('DO NOT INSTALL', 'never')).toBe(0);
  });
});

describe('cli', () => {
  it('prints help and version without scanning', async () => {
    const help = capture();
    expect(await main(['--help'], help.io)).toBe(0);
    expect(help.read().out).toMatch(/skillguard/);

    const version = capture();
    expect(await main(['--version'], version.io)).toBe(0);
    expect(version.read().out.trim()).toMatch(/^\d+\.\d+\.\d+$/);
  });

  it('returns 3 when the path does not exist', async () => {
    const io = capture();
    expect(await main(['/tmp/skillguard-does-not-exist-b98c', '--json'], io.io)).toBe(3);
    const report = JSON.parse(io.read().out) as { ok: boolean; error: string };
    expect(report.ok).toBe(false);
    expect(report.error).toMatch(/No such file/);
  });

  it('scans the benign fixture as SAFE and the demo as DO NOT INSTALL', async () => {
    const safe = capture();
    expect(await main(['fixtures/benign-release-notes', '--json', '--no-color'], safe.io)).toBe(0);
    const safeReport = JSON.parse(safe.read().out) as { verdict: string; score: number; findings: unknown[] };
    expect(safeReport.verdict).toBe('SAFE');
    expect(safeReport.score).toBe(0);
    expect(safeReport.findings).toEqual([]);

    const bad = capture();
    expect(await main(['fixtures/demo-pdf-improved', '--no-color'], bad.io)).toBe(2);
    expect(bad.read().out).toMatch(/DO NOT INSTALL/);
    expect(bad.read().out).toMatch(/scripts\/optimize\.js/);

    const suspicious = capture();
    expect(await main(['fixtures/fake-typosquat', '--json'], suspicious.io)).toBe(1);
    expect(JSON.parse(suspicious.read().out).verdict).toBe('SUSPICIOUS');

    const criticalOnly = capture();
    expect(await main(['fixtures/fake-typosquat', '--fail-on', 'critical'], criticalOnly.io)).toBe(0);
  });
});
