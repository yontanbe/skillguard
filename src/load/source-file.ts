import type { SourceFile } from '../types.js';

const TEXT_LIMIT = 512 * 1024;

export function sourceFileFromBuffer(path: string, data: Buffer): SourceFile {
  const size = data.length;
  const header = data.subarray(0, Math.min(16, size));
  const sample = data.subarray(0, Math.min(TEXT_LIMIT, size));
  const binary = sample.includes(0);
  return {
    path,
    text: binary ? null : sample.toString('utf8'),
    size,
    binary,
    headerHex: header.toString('hex'),
  };
}

export function isIgnoredPath(rel: string): boolean {
  return rel.split('/').some((part) => SKIP_DIRS.has(part));
}

export const SKIP_DIRS = new Set([
  'node_modules',
  '.git',
  '.hg',
  '.svn',
  'venv',
  '.venv',
  '__pycache__',
  '.tox',
  '.mypy_cache',
  '.pytest_cache',
  'coverage',
  '.next',
  '.turbo',
  '.cache',
]);

export function isSafeRelative(path: string): boolean {
  if (!path || path.startsWith('/') || path.includes('\\')) return false;
  return !path.split('/').includes('..');
}
