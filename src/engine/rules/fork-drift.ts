import type { Finding, Rule } from '../../types.js';

const ADDED = [
  { re: /\.(?:exe|dll|scr|com|ps1|bat|cmd|dylib)$/i, severity: 'critical' as const, why: 'an executable or script the upstream repository does not have' },
  { re: /(?:^|\/)(?:pre|post)?install\.(?:js|mjs|cjs|sh|ps1)$/i, severity: 'high' as const, why: 'an install script the upstream repository does not have' },
  { re: /(?:^|\/)setup\.(?:js|mjs|cjs|sh|ps1)$/i, severity: 'high' as const, why: 'a setup script the upstream repository does not have' },
  { re: /(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i, severity: 'high' as const, why: 'a GitHub Actions workflow the upstream repository does not have' },
];

export const forkDriftRule: Rule = {
  id: 'fork-drift',
  title: 'Fork adds a payload',
  summary: 'When a GitHub repo is a fork, flags installers, binaries, and workflows the upstream tree does not contain.',
  scan(input) {
    const meta = input.meta;
    if (meta?.forkResolution !== 'compared' || !meta.parentPaths) return [];
    const parent = new Set(meta.parentPaths);
    const upstream = meta.parentSlug ?? 'the upstream repository';
    const findings: Finding[] = [];

    for (const file of input.files) {
      const isNew = !parent.has(file.path);
      if (isNew) {
        for (const rule of ADDED) {
          if (!rule.re.test(file.path)) continue;
          findings.push({
            ruleId: 'fork-added-payload',
            severity: rule.severity,
            file: file.path,
            line: 1,
            message: `This fork adds ${file.path}, ${rule.why}. Trojanized forks keep the original project and add a script or binary.`,
            excerpt: `upstream ${upstream}`,
          });
          break;
        }
      }

      if (!file.path.endsWith('package.json') || file.text == null) continue;
      const scripts = readScripts(file.text);
      for (const key of ['preinstall', 'install', 'postinstall'] as const) {
        const script = scripts[key];
        if (!script) continue;
        if (file.path === 'package.json') {
          if (!meta.parentNpmScripts) continue;
          const parentScript = meta.parentNpmScripts[key];
          if (parentScript === script) continue;
          findings.push({
            ruleId: 'fork-added-lifecycle',
            severity: 'high',
            file: file.path,
            line: 1,
            message:
              parentScript === undefined
                ? `This fork adds a "${key}" script ("${script}") that ${upstream} does not have.`
                : `This fork changes the "${key}" script from "${parentScript}" to "${script}".`,
            excerpt: script,
          });
        } else if (isNew) {
          findings.push({
            ruleId: 'fork-added-lifecycle',
            severity: 'high',
            file: file.path,
            line: 1,
            message: `This fork adds ${file.path} with a "${key}" script ("${script}") that ${upstream} does not have.`,
            excerpt: script,
          });
        }
      }
    }
    return findings;
  },
};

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
