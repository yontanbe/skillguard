import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

const cli = readFileSync('dist/cli.js', 'utf8');
assert.match(cli, /^#!\/usr\/bin\/env node/);

function run(args) {
  return spawnSync(process.execPath, ['dist/cli.js', ...args], { encoding: 'utf8' });
}

const benign = run(['--no-color', 'fixtures/benign-release-notes']);
assert.equal(benign.status, 0, benign.stdout + benign.stderr);
assert.match(benign.stdout, /SAFE/);

const bad = run(['--no-color', 'fixtures/demo-pdf-improved']);
assert.equal(bad.status, 2, bad.stdout + bad.stderr);
assert.match(bad.stdout, /DO NOT INSTALL/);
assert.match(bad.stdout, /scripts\/optimize\.js/);

const lookalike = run(['--json', 'fixtures/fake-typosquat']);
assert.equal(lookalike.status, 1, lookalike.stdout + lookalike.stderr);
const report = JSON.parse(lookalike.stdout);
assert.equal(report.ok, true);
assert.equal(report.verdict, 'SUSPICIOUS');
assert.ok(report.findings.some((finding) => finding.ruleId === 'typosquat-distance'));

console.log('bin smoke ok');
