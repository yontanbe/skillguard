import { readdir, readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import type { ScanInput, SourceFile } from '../types.js';
import { isIgnoredPath, SKIP_DIRS, sourceFileFromBuffer } from './source-file.js';

const FILE_CAP = 4000;

export async function loadLocal(target: string): Promise<ScanInput> {
  const root = path.resolve(target);
  let info;
  try {
    info = await stat(root);
  } catch {
    throw new Error(
      `No such file or directory: ${target}. Pass a local path or a https://github.com/owner/repo URL.`,
    );
  }

  const notes: string[] = [];
  const files: SourceFile[] = [];
  if (info.isFile()) {
    const data = await readFile(root);
    files.push(sourceFileFromBuffer(path.basename(root), data));
  } else if (info.isDirectory()) {
    await walk(root, root, files, notes);
  } else {
    throw new Error(`Not a file or directory: ${target}`);
  }

  let selected = files;
  if (files.length > FILE_CAP) {
    selected = [...files].sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
    selected = selected.slice(0, FILE_CAP);
    notes.push(`Scanned ${FILE_CAP} of ${files.length} files, preferring scripts, manifests, and workflows.`);
  }

  return {
    files: selected,
    rootLabel: target,
    notes,
    meta: { forkResolution: 'not-github', name: path.basename(root) },
  };
}

async function walk(dir: string, root: string, files: SourceFile[], notes: string[]): Promise<void> {
  const entries = await readdir(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (SKIP_DIRS.has(entry.name)) continue;
    const absolute = path.join(dir, entry.name);
    const rel = path.relative(root, absolute).split(path.sep).join('/');
    if (entry.isSymbolicLink()) {
      notes.push(`Skipped symlink ${rel}.`);
      continue;
    }
    if (entry.isDirectory()) {
      await walk(absolute, root, files, notes);
      continue;
    }
    if (!entry.isFile()) continue;
    if (isIgnoredPath(rel)) continue;
    const data = await readFile(absolute);
    const file = sourceFileFromBuffer(rel, data);
    if (data.length > 512 * 1024 && file.text != null) {
      notes.push(`${rel} is larger than 512KB; only the first 512KB was scanned.`);
    }
    files.push(file);
  }
}

function priority(filePath: string): number {
  const base = filePath.split('/').pop() ?? '';
  if (/^(SKILL\.md|package\.json|server\.json|hooks\.json)$/i.test(base)) return 0;
  if (/\.(?:ps1|bat|cmd|exe|dll|scr)$/i.test(base)) return 1;
  if (/\.(?:sh|bash|zsh)$/i.test(base) || filePath.includes('.github/workflows')) return 2;
  if (/\.(?:js|mjs|cjs|ts|tsx|py|rb|go)$/i.test(base)) return 3;
  if (/\.(?:json|ya?ml|toml)$/i.test(base)) return 4;
  if (/\.(?:md|mdx)$/i.test(base)) return 5;
  return 6;
}
