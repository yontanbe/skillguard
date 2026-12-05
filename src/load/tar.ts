import { gunzipSync } from 'node:zlib';

export interface TarEntry {
  path: string;
  data: Buffer;
}

const MAX_UNCOMPRESSED = 40 * 1024 * 1024;

export function readTarGz(input: Buffer): TarEntry[] {
  let tar: Buffer;
  try {
    tar = gunzipSync(input, { maxOutputLength: MAX_UNCOMPRESSED });
  } catch {
    throw new Error('Could not read the GitHub archive (gzip). The download may be truncated or too large.');
  }
  return readTar(tar);
}

export function readTar(tar: Buffer): TarEntry[] {
  const entries: TarEntry[] = [];
  let offset = 0;
  let pendingName: string | null = null;

  while (offset + 512 <= tar.length) {
    const header = tar.subarray(offset, offset + 512);
    offset += 512;
    if (isZero(header)) break;

    const nameRaw = cString(header.subarray(0, 100));
    const prefix = cString(header.subarray(345, 500));
    const size = parseOctal(header.subarray(124, 136));
    if (size == null) break;
    const typeflag = String.fromCharCode(header[156] ?? 0);
    if (offset + size > tar.length) break;
    const data = Buffer.from(tar.subarray(offset, offset + size));
    offset += Math.ceil(size / 512) * 512;

    if (typeflag === 'L') {
      pendingName = data.toString('utf8').replace(/\0+$/, '');
      continue;
    }
    if (typeflag === 'x') {
      const match = /(?:^|\s)path=([^\n]+)/.exec(data.toString('utf8'));
      if (match?.[1]) pendingName = match[1].trim();
      continue;
    }
    if (typeflag === 'g' || typeflag === '5') {
      pendingName = null;
      continue;
    }

    let full = pendingName ?? (prefix ? `${prefix}/${nameRaw}` : nameRaw);
    pendingName = null;
    full = full.replace(/^\.\/+/, '').replace(/\0/g, '');
    if (!full || full.endsWith('/')) continue;
    if (typeflag === '2' || typeflag === '1') continue;
    if (typeflag !== '0' && typeflag !== '\0') continue;
    entries.push({ path: full, data });
    if (entries.length >= 5000) break;
  }
  return entries;
}

/** GitHub codeload archives wrap every file in one top-level directory. */
export function stripTopDirectory(entries: TarEntry[]): TarEntry[] {
  if (entries.length === 0) return entries;
  const first = entries[0]?.path.split('/')[0];
  if (!first) return entries;
  if (!entries.every((entry) => entry.path.split('/')[0] === first)) return entries;
  return entries
    .map((entry) => ({ ...entry, path: entry.path.split('/').slice(1).join('/') }))
    .filter((entry) => entry.path.length > 0);
}

function isZero(buf: Buffer): boolean {
  for (const byte of buf) if (byte !== 0) return false;
  return true;
}

function cString(buf: Buffer): string {
  const end = buf.indexOf(0);
  return buf.subarray(0, end === -1 ? buf.length : end).toString('utf8');
}

function parseOctal(buf: Buffer): number | null {
  const text = cString(buf).trim();
  if (!text) return 0;
  if (!/^[0-7]+$/.test(text)) return null;
  return Number.parseInt(text, 8);
}
