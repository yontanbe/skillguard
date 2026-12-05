import { scan } from '../src/engine/scan.js';
import type { RepoMeta, ScanResult, SourceFile } from '../src/types.js';

export function file(path: string, text: string | null, extra: Partial<SourceFile> = {}): SourceFile {
  return {
    path,
    text,
    size: extra.size ?? (text ? text.length : 0),
    binary: extra.binary ?? text == null,
    headerHex: extra.headerHex ?? '',
  };
}

export function scanText(
  files: { path: string; text: string | null; headerHex?: string }[],
  meta?: RepoMeta,
  rootLabel = 'virtual',
): ScanResult {
  return scan({
    files: files.map((item) => file(item.path, item.text, { headerHex: item.headerHex })),
    rootLabel,
    meta,
  });
}

export function ids(result: ScanResult): string[] {
  return result.findings.map((finding) => finding.ruleId);
}
