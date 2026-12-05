import { stat } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { ScanInput, SourceFile } from '../types.js';
import { loadLocal } from './local.js';

export interface InstalledPlace {
  path: string;
}

export function installedCandidates(env: NodeJS.ProcessEnv = process.env, platform = process.platform): InstalledPlace[] {
  const home = env.HOME || env.USERPROFILE || os.homedir();
  const cwd = env.SKILLGUARD_CWD || process.cwd();
  const places = [
    path.join(home, '.claude', 'skills'),
    path.join(home, '.claude', 'plugins'),
    path.join(home, '.claude', 'settings.json'),
    path.join(home, '.claude.json'),
    path.join(home, '.cursor', 'skills'),
    path.join(home, '.cursor', 'rules'),
    path.join(home, '.cursor', 'mcp.json'),
    path.join(home, '.codex'),
    path.join(home, '.gemini'),
    path.join(home, '.codeium', 'windsurf'),
    path.join(cwd, '.claude'),
    path.join(cwd, '.cursor'),
    path.join(cwd, '.windsurf'),
    path.join(cwd, '.gemini'),
    path.join(cwd, 'AGENTS.md'),
    path.join(cwd, 'GEMINI.md'),
    path.join(cwd, '.github', 'copilot-instructions.md'),
  ];
  if (platform === 'darwin') {
    places.push(path.join(home, 'Library', 'Application Support', 'Claude', 'claude_desktop_config.json'));
  } else if (platform === 'win32') {
    places.push(path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'Claude', 'claude_desktop_config.json'));
  } else {
    places.push(path.join(home, '.config', 'Claude', 'claude_desktop_config.json'));
  }
  return places.map((place) => ({ path: place }));
}

export async function loadInstalled(env: NodeJS.ProcessEnv = process.env, platform = process.platform): Promise<ScanInput> {
  const notes: string[] = [];
  const files: SourceFile[] = [];
  let found = 0;
  for (const place of installedCandidates(env, platform)) {
    try {
      await stat(place.path);
    } catch {
      continue;
    }
    found += 1;
    const loaded = await loadLocal(place.path);
    const prefix = place.path.split(path.sep).join('/');
    for (const file of loaded.files) {
      files.push({ ...file, path: `${prefix}/${file.path}`.replace(/\/{2,}/g, '/') });
    }
    notes.push(...(loaded.notes ?? []).map((note) => `${prefix}: ${note}`));
  }
  if (found === 0) {
    notes.push('No installed skill, rule, or MCP config locations were found.');
  } else {
    notes.push(`Scanned ${found} installed location${found === 1 ? '' : 's'}.`);
  }
  return {
    files,
    rootLabel: 'installed skills and MCP configs',
    notes,
    meta: { forkResolution: 'not-github' },
  };
}
