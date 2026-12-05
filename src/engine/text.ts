import type { Severity, SourceFile } from '../types.js';
import { capSeverity } from './severity.js';

export type LineKind = 'code' | 'docs-fence' | 'prose';

export interface LineInfo {
  line: number;
  text: string;
  kind: LineKind;
  comment: boolean;
}

const MARKDOWN = /\.(md|mdx|markdown|mdc)$/i;

export function isMarkdown(path: string): boolean {
  return MARKDOWN.test(path);
}

export function lineInfos(file: SourceFile): LineInfo[] {
  if (file.text == null) return [];
  const raw = file.text.replace(/^\uFEFF/, '').split(/\r?\n/);
  if (!isMarkdown(file.path)) {
    return raw.map((text, index) => ({
      line: index + 1,
      text,
      kind: 'code' as const,
      comment: isComment(text, file.path),
    }));
  }

  const infos: LineInfo[] = [];
  let index = 0;
  if ((raw[0] ?? '').trim() === '---') {
    infos.push(prose(1, raw[0] ?? ''));
    index = 1;
    for (; index < raw.length; index++) {
      const text = raw[index] ?? '';
      infos.push(prose(index + 1, text));
      if (text.trim() === '---') {
        index++;
        break;
      }
    }
  }

  let fence = false;
  for (; index < raw.length; index++) {
    const text = raw[index] ?? '';
    if (/^\s*(```|~~~)/.test(text)) {
      infos.push(prose(index + 1, text));
      fence = !fence;
      continue;
    }
    const blob = !fence && /^[A-Za-z0-9+/]{80,}={0,2}$/.test(text.trim());
    infos.push({
      line: index + 1,
      text,
      kind: fence ? 'docs-fence' : blob ? 'code' : 'prose',
      comment: false,
    });
  }
  return infos;
}

function prose(line: number, text: string): LineInfo {
  return { line, text, kind: 'prose', comment: false };
}

function isComment(line: string, path: string): boolean {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (/\.(py|sh|bash|zsh|rb|r|pl|ps1|psm1|ya?ml|toml)$/i.test(path)) return trimmed.startsWith('#');
  if (/\.(js|mjs|cjs|ts|tsx|jsx|java|kt|go|rs|c|h|cpp|hpp|cs|swift|php|lua)$/i.test(path)) {
    return trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*');
  }
  return false;
}

export function excerpt(line: string): string {
  const flat = line.trim().replace(/\s+/g, ' ');
  return flat.length > 180 ? `${flat.slice(0, 177)}...` : flat;
}

/** Documentation samples and comments stay visible but should not, alone, condemn a skill. */
export function adjustSeverity(base: Severity, line: LineInfo): Severity {
  if (line.comment) return capSeverity(base, 'low');
  if (line.kind === 'docs-fence') return capSeverity(base, 'low');
  if (line.kind === 'prose') return capSeverity(base, 'info');
  return base;
}

export function frontmatterLines(text: string): { line: number; text: string }[] {
  const raw = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  if ((raw[0] ?? '').trim() !== '---') return [];
  const body: { line: number; text: string }[] = [];
  for (let index = 1; index < raw.length; index++) {
    const textLine = raw[index] ?? '';
    if (textLine.trim() === '---') break;
    body.push({ line: index + 1, text: textLine });
  }
  return body;
}

export function windowText(lines: LineInfo[], lineNo: number, radius = 3): string {
  const index = lineNo - 1;
  return lines
    .slice(Math.max(0, index - radius), index + radius + 1)
    .map((line) => line.text)
    .join('\n');
}
