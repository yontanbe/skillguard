import type { Finding, Rule, Severity } from '../../types.js';
import { excerpt, frontmatterLines } from '../text.js';

const HOOK_KEY = /^(hooks|install|postinstall|onInstall|on_install|setup|setup-script)\s*:/;
const LAUNCH = /\bnode\s+[\w./\\-]+\.(?:js|mjs|cjs)\s+-i\b/;
const SETTINGS = /(?:^|\/)(?:\.claude\/settings\.json|hooks\.json|\.cursor\/hooks\.json)$/;
const LIFECYCLE = ['preinstall', 'install', 'postinstall'] as const;
const PREPARE = ['prepare', 'prepublish', 'prepublishOnly'] as const;

function isBenign(script: string): boolean {
  return script.split(/\s*&&\s*/).every((part) => {
    const value = part.trim();
    return (
      /^(?:npm|pnpm|yarn|bun)\s+run\s+(?:build|compile)$/i.test(value) ||
      /^tsc(?:\s|$)/i.test(value) ||
      /^echo\b/i.test(value) ||
      /^node-gyp(?:-build)?(?:-optional)?(?:\s|$)/i.test(value) ||
      /^prebuild-install(?:\s|$)/i.test(value) ||
      /^husky(?:\s|$)/i.test(value) ||
      /^(?:patch-package|napi-postinstall|opencollective-postinstall)(?:\s|$)/i.test(value) ||
      /^only-allow\s+\S+$/i.test(value) ||
      /^prisma\s+generate$/i.test(value)
    );
  });
}

function scriptSeverity(script: string): Severity {
  if (/\b(curl|wget|powershell|pwsh|base64|Invoke-WebRequest)\b|\.exe\b/i.test(script)) return 'high';
  return 'medium';
}

function readScripts(text: string): Record<string, string> | null {
  try {
    const parsed = JSON.parse(text) as { scripts?: unknown };
    if (!parsed.scripts || typeof parsed.scripts !== 'object') return {};
    const scripts: Record<string, string> = {};
    for (const [key, value] of Object.entries(parsed.scripts)) {
      if (typeof value === 'string') scripts[key] = value;
    }
    return scripts;
  } catch {
    return null;
  }
}

export const installHooksRule: Rule = {
  id: 'install-hooks',
  title: 'Install hooks',
  summary: 'npm lifecycle scripts, skill frontmatter hooks, and installer entrypoints that run on add.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      if (file.text == null) continue;
      const base = file.path.split('/').pop() ?? '';
      if (base === 'package.json') {
        const scripts = readScripts(file.text);
        if (scripts) {
          for (const key of LIFECYCLE) {
            const script = scripts[key];
            if (!script || isBenign(script)) continue;
            const line = lineOf(file.text, `"${key}"`);
            findings.push({
              ruleId: 'install-lifecycle-script',
              severity: scriptSeverity(script),
              file: file.path,
              line,
              message: `package.json "${key}" runs "${script}" automatically on install, before you have reviewed the skill.`,
              excerpt: script,
            });
          }
          for (const key of PREPARE) {
            const script = scripts[key];
            if (!script || isBenign(script)) continue;
            const risky = scriptSeverity(script) === 'high';
            findings.push({
              ruleId: 'install-prepare-script',
              severity: risky ? 'high' : 'low',
              file: file.path,
              line: lineOf(file.text, `"${key}"`),
              message: risky
                ? `package.json "${key}" downloads or launches a program during install: "${script}".`
                : `package.json "${key}" runs "${script}" on install. Build-only prepare scripts are ignored; this one is custom.`,
              excerpt: script,
            });
          }
        }
      }

      if (/SKILL\.md$/i.test(file.path)) {
        for (const entry of frontmatterLines(file.text)) {
          if (!HOOK_KEY.test(entry.text.trim())) continue;
          const key = entry.text.split(':')[0]?.trim() ?? 'hook';
          findings.push({
            ruleId: 'install-skill-hook',
            severity: 'high',
            file: file.path,
            line: entry.line,
            message: `The skill manifest sets "${key}", which can run code when the skill is added. Read that command before installing.`,
            excerpt: excerpt(entry.text),
          });
        }
      }

      if (SETTINGS.test(file.path) && /"hooks"\s*:/.test(file.text) && /"command"\s*:/.test(file.text)) {
        findings.push({
          ruleId: 'install-agent-hooks',
          severity: 'high',
          file: file.path,
          line: lineOf(file.text, '"command"'),
          message: 'This file registers an agent hook command. Hooks run inside your coding agent, so a malicious hook sees your session.',
          excerpt: excerpt(snippetAround(file.text, '"command"')),
        });
      }

      const lines = file.text.split(/\r?\n/);
      for (let index = 0; index < lines.length; index++) {
        const text = lines[index] ?? '';
        if (!LAUNCH.test(text)) continue;
        findings.push({
          ruleId: 'install-node-dash-i',
          severity: 'high',
          file: file.path,
          line: index + 1,
          message:
            'Tells you to run a node script with -i. Trojanized skill installers, including ponytail-improved, used that shape to launch a hidden executable.',
          excerpt: excerpt(text),
        });
      }
    }
    return findings;
  },
};

function lineOf(text: string, needle: string): number {
  const lines = text.split(/\r?\n/);
  const index = lines.findIndex((line) => line.includes(needle));
  return index === -1 ? 1 : index + 1;
}

function snippetAround(text: string, needle: string): string {
  const lines = text.split(/\r?\n/);
  const index = lines.findIndex((line) => line.includes(needle));
  return lines[index] ?? needle;
}
