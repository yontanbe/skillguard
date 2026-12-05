import type { ScanInput, SourceFile } from '../types.js';
import type { GitHubTarget } from './github-url.js';
import { isIgnoredPath, isSafeRelative, sourceFileFromBuffer } from './source-file.js';
import { readTarGz, stripTopDirectory, type TarEntry } from './tar.js';

const API = 'https://api.github.com';
const TARBALL_LIMIT_KB = 25_000;
const API_FILE_CAP = 250;
const RAW_LIMIT = 400 * 1024;

interface RepoJson {
  full_name?: string;
  name?: string;
  description?: string | null;
  default_branch?: string;
  size?: number;
  fork?: boolean;
  owner?: { login?: string };
  parent?: { full_name?: string; default_branch?: string };
  message?: string;
}

interface TreeJson {
  truncated?: boolean;
  tree?: { path?: string; type?: string; size?: number }[];
  message?: string;
}

export interface LoadOptions {
  token?: string;
  fetchImpl?: typeof fetch;
}

export async function loadGitHub(target: GitHubTarget, options: LoadOptions = {}): Promise<ScanInput> {
  const fetchImpl = options.fetchImpl ?? fetch;
  const token = options.token;
  const repo = await getJson<RepoJson>(
    `${API}/repos/${target.owner}/${target.repo}`,
    fetchImpl,
    token,
  );
  if (!repo.default_branch || !repo.name) {
    throw new Error(repo.message || `GitHub repository ${target.owner}/${target.repo} was not found.`);
  }
  const ref = target.ref || repo.default_branch;
  const notes: string[] = [];
  const useApi = (repo.size ?? 0) > TARBALL_LIMIT_KB;
  let files = useApi
    ? await loadViaApi(target, ref, fetchImpl, token, notes)
    : await loadViaTarball(target, ref, fetchImpl, token, notes);

  if (target.subpath) {
    const prefix = target.subpath.replace(/\/$/, '');
    files = files.filter((file) => file.path === prefix || file.path.startsWith(`${prefix}/`));
    if (files.length === 0) {
      throw new Error(`No files under "${prefix}" in ${target.owner}/${target.repo}@${ref}.`);
    }
  }

  const meta = await forkMeta(repo, fetchImpl, token, notes);
  const label = target.subpath
    ? `https://github.com/${target.owner}/${target.repo}/tree/${ref}/${target.subpath}`
    : `https://github.com/${target.owner}/${target.repo}`;

  return {
    files,
    rootLabel: label,
    notes,
    meta: {
      slug: `${target.owner}/${target.repo}`,
      owner: repo.owner?.login ?? target.owner,
      name: repo.name,
      description: repo.description ?? undefined,
      ...meta,
    },
  };
}

async function loadViaTarball(
  target: GitHubTarget,
  ref: string,
  fetchImpl: typeof fetch,
  token: string | undefined,
  notes: string[],
): Promise<SourceFile[]> {
  const url = `https://codeload.github.com/${target.owner}/${target.repo}/tar.gz/${encodePath(ref)}`;
  const response = await fetchImpl(url, { headers: headers(token), signal: AbortSignal.timeout(30_000) });
  if (!response.ok) {
    throw new Error(`GitHub archive download failed (${response.status}) for ${target.owner}/${target.repo}@${ref}.`);
  }
  const bytes = Buffer.from(await response.arrayBuffer());
  const entries = stripTopDirectory(readTarGz(bytes));
  const files: SourceFile[] = [];
  for (const entry of entries) {
    const file = entryToSource(entry);
    if (!file) continue;
    files.push(file);
  }
  if (entries.length >= 5000) {
    notes.push('The archive has more than 5000 files; the scan stopped early.');
  }
  return files;
}

async function loadViaApi(
  target: GitHubTarget,
  ref: string,
  fetchImpl: typeof fetch,
  token: string | undefined,
  notes: string[],
): Promise<SourceFile[]> {
  const tree = await getJson<TreeJson>(
    `${API}/repos/${target.owner}/${target.repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`,
    fetchImpl,
    token,
  );
  if (tree.truncated) notes.push('GitHub truncated the file tree. Some paths were not scanned.');
  const prefix = target.subpath?.replace(/\/$/, '');
  if (!prefix) {
    notes.push('Repository is large, so Skillguard fetched the highest-priority files instead of the full archive.');
  }
  const blobs = (tree.tree ?? []).filter((item) => {
    if (item.type !== 'blob' || !item.path || !isSafeRelative(item.path)) return false;
    if (!prefix) return true;
    return item.path === prefix || item.path.startsWith(`${prefix}/`);
  });
  const ranked = blobs
    .filter((item) => item.path && !isIgnoredPath(item.path))
    .sort((a, b) => priority(a.path ?? '') - priority(b.path ?? '') || (a.path ?? '').localeCompare(b.path ?? ''));
  const chosen = ranked.slice(0, API_FILE_CAP);
  if (ranked.length > chosen.length) {
    notes.push(`Fetched ${chosen.length} of ${ranked.length} files from the GitHub API.`);
  }
  const files: SourceFile[] = [];
  await mapPool(chosen, 8, async (item) => {
    const itemPath = item.path;
    if (!itemPath) return;
    if ((item.size ?? 0) > RAW_LIMIT && !isDangerous(itemPath)) {
      files.push({ path: itemPath, text: null, size: item.size ?? 0, binary: false, headerHex: '' });
      return;
    }
    const rawUrl = `https://raw.githubusercontent.com/${target.owner}/${target.repo}/${encodePath(ref)}/${encodePath(itemPath)}`;
    const response = await fetchImpl(rawUrl, { headers: headers(token), signal: AbortSignal.timeout(20_000) });
    if (!response.ok) return;
    const data = Buffer.from(await response.arrayBuffer());
    const file = sourceFileFromBuffer(itemPath, data.subarray(0, RAW_LIMIT));
    files.push({ ...file, size: item.size ?? data.length });
  });
  return files.sort((a, b) => a.path.localeCompare(b.path));
}

async function forkMeta(
  repo: RepoJson,
  fetchImpl: typeof fetch,
  token: string | undefined,
  notes: string[],
): Promise<Pick<NonNullable<ScanInput['meta']>, 'isFork' | 'parentSlug' | 'parentPaths' | 'parentNpmScripts' | 'forkResolution'>> {
  if (!repo.fork || !repo.parent?.full_name) {
    return { isFork: Boolean(repo.fork), forkResolution: 'not-a-fork' };
  }
  const parentSlug = repo.parent.full_name;
  const [parentOwner, parentRepo] = parentSlug.split('/');
  if (!parentOwner || !parentRepo) {
    notes.push('This repository is a fork, but the upstream name could not be read. Fork comparison was skipped.');
    return { isFork: true, parentSlug, forkResolution: 'parent-unavailable' };
  }
  try {
    let branch = repo.parent.default_branch;
    if (!branch) {
      const parentRepoJson = await getJson<RepoJson>(`${API}/repos/${parentOwner}/${parentRepo}`, fetchImpl, token);
      branch = parentRepoJson.default_branch;
    }
    if (!branch) throw new Error('no default branch');
    const tree = await getJson<TreeJson>(
      `${API}/repos/${parentOwner}/${parentRepo}/git/trees/${encodeURIComponent(branch)}?recursive=1`,
      fetchImpl,
      token,
    );
    if (tree.truncated || !tree.tree) {
      notes.push(`Upstream ${parentSlug} file list was incomplete, so fork comparison was skipped.`);
      return { isFork: true, parentSlug, forkResolution: 'parent-unavailable' };
    }
    const parentPaths = tree.tree.map((item) => item.path).filter((path): path is string => Boolean(path));
    let parentNpmScripts: Record<string, string> = {};
    const packageResponse = await fetchImpl(
      `https://raw.githubusercontent.com/${parentOwner}/${parentRepo}/${encodePath(branch)}/package.json`,
      { headers: headers(token), signal: AbortSignal.timeout(20_000) },
    );
    if (packageResponse.ok) {
      parentNpmScripts = readScripts(await packageResponse.text());
    }
    return { isFork: true, parentSlug, parentPaths, parentNpmScripts, forkResolution: 'compared' };
  } catch {
    notes.push(`Could not compare this fork with ${parentSlug}. The other rules still ran.`);
    return { isFork: true, parentSlug, forkResolution: 'parent-unavailable' };
  }
}

function entryToSource(entry: TarEntry): SourceFile | null {
  if (!isSafeRelative(entry.path) || isIgnoredPath(entry.path)) return null;
  return sourceFileFromBuffer(entry.path, entry.data);
}

function readScripts(text: string): Record<string, string> {
  try {
    const parsed = JSON.parse(text) as { scripts?: Record<string, unknown> };
    const scripts: Record<string, string> = {};
    for (const [key, value] of Object.entries(parsed.scripts ?? {})) {
      if (typeof value === 'string') scripts[key] = value;
    }
    return scripts;
  } catch {
    return {};
  }
}

async function getJson<T>(url: string, fetchImpl: typeof fetch, token: string | undefined): Promise<T> {
  const response = await fetchImpl(url, { headers: headers(token, true), signal: AbortSignal.timeout(20_000) });
  if (response.status === 403 || response.status === 429) {
    throw new Error(
      `GitHub API rate limit reached (${response.status}). Set GITHUB_TOKEN and run again for a higher limit.`,
    );
  }
  if (response.status === 404) {
    throw new Error(`GitHub returned 404 for ${url}. Check the repository, branch, and path.`);
  }
  if (!response.ok) {
    throw new Error(`GitHub API request failed (${response.status}) for ${url}.`);
  }
  return (await response.json()) as T;
}

function headers(token: string | undefined, api = false): Record<string, string> {
  const result: Record<string, string> = {
    'User-Agent': 'skillguard',
    Accept: api ? 'application/vnd.github+json' : 'application/octet-stream',
  };
  if (api) result['X-GitHub-Api-Version'] = '2022-11-28';
  if (token) result.Authorization = `Bearer ${token}`;
  return result;
}

function encodePath(value: string): string {
  return value.split('/').map((part) => encodeURIComponent(part)).join('/');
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

function isDangerous(filePath: string): boolean {
  return /\.(?:exe|dll|scr|ps1|bat|cmd|sh|so|dylib)$/i.test(filePath);
}

async function mapPool<T>(items: T[], limit: number, fn: (item: T) => Promise<void>): Promise<void> {
  let cursor = 0;
  const workers = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor++;
      const item = items[index];
      if (item === undefined) return;
      await fn(item);
    }
  });
  await Promise.all(workers);
}
