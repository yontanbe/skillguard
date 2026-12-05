import { scan } from './engine/scan.js';
import type { RepoMeta, ScanResult, SourceFile } from './types.js';

export interface VirtualFile {
  path: string;
  text?: string | null;
  binary?: boolean;
  headerHex?: string;
  size?: number;
}

export interface VirtualScan {
  files: VirtualFile[];
  target?: string;
  meta?: RepoMeta;
  notes?: string[];
}

/** Browser entry. No filesystem and no network — the page fetches bytes, then calls this. */
export function scanVirtual(input: VirtualScan): ScanResult {
  const files: SourceFile[] = input.files.map((file) => {
    const text = file.text ?? null;
    return {
      path: file.path,
      text,
      size: file.size ?? (text ? text.length : 0),
      binary: file.binary ?? text == null,
      headerHex: file.headerHex ?? '',
    };
  });
  return scan({
    files,
    rootLabel: input.target ?? 'virtual',
    meta: input.meta,
    notes: input.notes,
  });
}
