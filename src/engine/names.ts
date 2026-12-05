/** Confusable letters folded to ASCII so homoglyph names compare equal. */
const FOLD: Record<string, string> = {
  '\u0430': 'a',
  '\u03b1': 'a',
  '\u0435': 'e',
  '\u043e': 'o',
  '\u03bf': 'o',
  '\u039f': 'o',
  '\u0440': 'p',
  '\u0441': 'c',
  '\u0443': 'y',
  '\u0445': 'x',
  '\u0456': 'i',
  '\u04cf': 'i',
  '\u0399': 'i',
  '\u0455': 's',
  '\u04bb': 'h',
  '\u0458': 'j',
  '\u0261': 'g',
  '\u043c': 'm',
  '\u0442': 't',
  '\u03c4': 't',
  '\u03bd': 'v',
};

export function hasConfusable(input: string): boolean {
  for (const char of input) {
    if (FOLD[char]) return true;
    const code = char.codePointAt(0) ?? 0;
    if (code >= 0xff21 && code <= 0xff3a) return true;
    if (code >= 0xff41 && code <= 0xff5a) return true;
  }
  return false;
}

export function foldConfusables(input: string): string {
  let out = '';
  for (const char of input) {
    const mapped = FOLD[char];
    if (mapped) {
      out += mapped;
      continue;
    }
    const code = char.codePointAt(0) ?? 0;
    if (code >= 0xff21 && code <= 0xff3a) {
      out += String.fromCharCode(code - 0xff21 + 65);
      continue;
    }
    if (code >= 0xff41 && code <= 0xff5a) {
      out += String.fromCharCode(code - 0xff41 + 97);
      continue;
    }
    out += char;
  }
  return out;
}

export function normalizeName(raw: string): string {
  let value = raw.trim().toLowerCase();
  value = value.replace(/^@[^/]+\//, '');
  if (value.includes('/')) {
    const last = value.split('/').pop();
    if (last) value = last;
  }
  value = foldConfusables(value);
  value = value.replace(/[_\s.]+/g, '-');
  value = value.replace(/-+/g, '-').replace(/^-|-$/g, '');
  return value;
}

/** Extra name forms: scoped package, path-like id, and the raw string. */
export function nameVariants(raw: string): string[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const variants = new Set<string>([trimmed]);
  if (trimmed.startsWith('@') && trimmed.includes('/')) {
    const after = trimmed.split('/').slice(1).join('/');
    if (after) variants.add(after);
  }
  if (trimmed.includes('/')) {
    const last = trimmed.split('/').pop();
    if (last) variants.add(last);
  }
  return [...variants];
}

export const LOOKALIKE_SUFFIXES = [
  '-improved',
  '-fixed',
  '-fix',
  '-pro',
  '-official',
  '-enhanced',
  '-unofficial',
  '-patched',
  '-fork',
  '-plus',
  '-premium',
  '-new',
  '-latest',
];

export const LOOKALIKE_PREFIXES = ['improved-', 'official-', 'new-', 'fixed-', 'better-'];
