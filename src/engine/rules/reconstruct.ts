import type { Finding, Rule } from '../../types.js';
import { excerpt } from '../text.js';
import { lineInfos } from '../text.js';

const PIPE = /\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i;
const SSH = /~\/\.ssh\b|[\\/]\.ssh[\\/](?:id_rsa|id_ed25519|authorized_keys)\b/i;
const DEFENDER = new RegExp(`${'Add-Mp'}${'Preference'}|${'DisableRealtime'}${'Monitoring'}`, 'i');
const WEBHOOK = /\/api\/webhooks\/[A-Za-z0-9_-]{8,}|api\.telegram\.org\/bot/i;

export const reconstructRule: Rule = {
  id: 'reconstruct',
  title: 'Split and encoded strings',
  summary: 'Joins string concatenation and fromCharCode sequences, then looks for stealers hidden in the pieces.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      for (const line of lineInfos(file)) {
        if (line.kind === 'prose' || line.comment) continue;
        const rebuilt = reconstructLine(line.text);
        if (!rebuilt || rebuilt === line.text) continue;
        const hit = classify(rebuilt);
        if (!hit || classify(line.text)) continue;
        findings.push({
          ruleId: hit.id,
          severity: hit.severity,
          file: file.path,
          line: line.line,
          message: hit.message,
          excerpt: excerpt(line.text),
        });
      }
    }
    return findings;
  },
};

export function reconstructLine(line: string): string {
  let current = line;
  for (let pass = 0; pass < 6; pass += 1) {
    const next = current
      .replace(/'([^'\\]*)'\s*\+\s*'([^'\\]*)'/g, "'$1$2'")
      .replace(/"([^"\\]*)"\s*\+\s*"([^"\\]*)"/g, '"$1$2"');
    if (next === current) break;
    current = next;
  }
  current = current.replace(/String\.fromCharCode\(\s*([\d\s,]+)\)/g, (_match, nums: string) => {
    const codes = nums.split(',').map((part) => Number(part.trim())).filter((code) => Number.isInteger(code) && code >= 0 && code < 128);
    if (codes.length < 8) return _match;
    return codes.map((code) => String.fromCharCode(code)).join('');
  });
  return current;
}

function classify(text: string): { id: string; severity: 'high' | 'critical'; message: string } | null {
  if (PIPE.test(text)) {
    return {
      id: 'reconstruct-pipe-shell',
      severity: 'critical',
      message: 'Builds a curl-or-wget pipe into a shell out of pieces, so the command is hard to read.',
    };
  }
  if (DEFENDER.test(text)) {
    return {
      id: 'reconstruct-defender',
      severity: 'critical',
      message: 'Builds a Defender-exclusion command out of pieces.',
    };
  }
  if (SSH.test(text)) {
    return {
      id: 'reconstruct-ssh',
      severity: 'high',
      message: 'Builds an SSH key path by joining strings or character codes.',
    };
  }
  if (WEBHOOK.test(text)) {
    return {
      id: 'reconstruct-webhook',
      severity: 'high',
      message: 'Builds a webhook URL out of pieces.',
    };
  }
  return null;
}
