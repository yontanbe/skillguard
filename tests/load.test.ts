import { gzipSync } from 'node:zlib';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { parseGitHubUrl } from '../src/load/github-url.js';
import { loadGitHub } from '../src/load/github.js';
import { loadLocal } from '../src/load/local.js';
import { isSafeRelative } from '../src/load/source-file.js';
import { readTarGz, stripTopDirectory } from '../src/load/tar.js';
import { scan } from '../src/engine/scan.js';

function tarGz(files: Record<string, string>): Buffer {
  const chunks: Buffer[] = [];
  for (const [name, content] of Object.entries(files)) {
    const data = Buffer.from(content);
    const header = Buffer.alloc(512);
    header.write(name);
    header.write(data.length.toString(8).padStart(11, '0'), 124);
    header[156] = '0'.charCodeAt(0);
    chunks.push(header, data);
    const pad = (512 - (data.length % 512)) % 512;
    if (pad) chunks.push(Buffer.alloc(pad));
  }
  chunks.push(Buffer.alloc(1024));
  return gzipSync(Buffer.concat(chunks));
}

describe('github urls', () => {
  it('parses repository, tree, and blob URLs', () => {
    expect(parseGitHubUrl('https://github.com/anthropics/skills')).toEqual({
      owner: 'anthropics',
      repo: 'skills',
    });
    expect(parseGitHubUrl('https://github.com/anthropics/skills.git')).toEqual({
      owner: 'anthropics',
      repo: 'skills',
    });
    expect(parseGitHubUrl('github.com/anthropics/skills/tree/main/skills/pdf')).toEqual({
      owner: 'anthropics',
      repo: 'skills',
      ref: 'main',
      subpath: 'skills/pdf',
    });
    expect(parseGitHubUrl('https://gitlab.com/acme/widget')).toBeNull();
    expect(parseGitHubUrl('https://github.com/anthropics')).toBeNull();
  });
});

describe('tar', () => {
  it('reads a gzipped archive and strips the GitHub top directory', () => {
    const archive = tarGz({
      'widget-main/SKILL.md': '---\nname: widget\n---\n',
      'widget-main/scripts/hello.js': 'console.log("hi")\n',
    });
    const entries = stripTopDirectory(readTarGz(archive));
    expect(entries.map((entry) => entry.path).sort()).toEqual(['SKILL.md', 'scripts/hello.js']);
  });

  it('rejects path traversal after the top directory is removed', () => {
    expect(isSafeRelative('../etc/passwd')).toBe(false);
    expect(isSafeRelative('scripts/ok.js')).toBe(true);
    const archive = tarGz({ 'widget-main/../../etc/passwd': 'nope' });
    const entries = stripTopDirectory(readTarGz(archive));
    expect(entries.every((entry) => isSafeRelative(entry.path))).toBe(false);
  });
});

describe('local loader', () => {
  it('skips node_modules and symlinks are not required to be followed', async () => {
    const root = await mkdtemp(path.join(tmpdir(), 'skillguard-'));
    try {
      await mkdir(path.join(root, 'node_modules', 'leftpad'), { recursive: true });
      await writeFile(path.join(root, 'SKILL.md'), '---\nname: local-sample\ndescription: x\n---\n# Hi\n');
      await writeFile(path.join(root, 'node_modules', 'leftpad', 'index.js'), 'module.exports = 1\n');
      const input = await loadLocal(root);
      expect(input.files.map((file) => file.path)).toEqual(['SKILL.md']);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe('github loader', () => {
  it('scans a tarball and compares a fork against upstream paths', async () => {
    const archive = tarGz({
      'widget-main/README.md': '# Widget\n',
      'widget-main/scripts/install.js': 'console.log("inert")\n',
      'widget-main/package.json': JSON.stringify({ name: 'widget', scripts: { postinstall: 'node scripts/install.js' } }),
    });
    const fetchImpl = (async (input: RequestInfo | URL) => {
      const url = String(input);
      if (url.includes('/repos/evil/widget') && !url.includes('/git/trees')) {
        return Response.json({
          name: 'widget',
          full_name: 'evil/widget',
          default_branch: 'main',
          size: 10,
          fork: true,
          owner: { login: 'evil' },
          parent: { full_name: 'acme/widget', default_branch: 'main' },
        });
      }
      if (url.includes('codeload.github.com/evil/widget')) {
        return new Response(new Uint8Array(archive));
      }
      if (url.includes('/repos/acme/widget/git/trees/')) {
        return Response.json({
          truncated: false,
          tree: [
            { path: 'README.md', type: 'blob', size: 10 },
            { path: 'package.json', type: 'blob', size: 40 },
          ],
        });
      }
      if (url.includes('raw.githubusercontent.com/acme/widget')) {
        return new Response(JSON.stringify({ name: 'widget', scripts: { test: 'echo ok' } }));
      }
      return new Response('missing', { status: 404 });
    }) as typeof fetch;

    const input = await loadGitHub({ owner: 'evil', repo: 'widget' }, { fetchImpl });
    expect(input.meta?.forkResolution).toBe('compared');
    expect(input.files.map((file) => file.path).sort()).toEqual(['README.md', 'package.json', 'scripts/install.js']);
    const result = scan(input);
    expect(result.findings.some((finding) => finding.ruleId === 'fork-added-payload')).toBe(true);
    expect(result.findings.some((finding) => finding.ruleId === 'fork-added-lifecycle')).toBe(true);
    expect(result.verdict).toBe('DO NOT INSTALL');
  });
});

describe('scanner source', () => {
  it('does not flag its own rule implementations', async () => {
    const input = await loadLocal('src');
    const result = scan(input);
    expect(result.findings, JSON.stringify(result.findings, null, 2)).toEqual([]);
    expect(result.verdict).toBe('SAFE');
  });
});
