import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';

export const TOOLS = ['claude', 'cursor', 'codex', 'windsurf', 'gemini', 'copilot', 'agents'] as const;
export type ToolName = (typeof TOOLS)[number];

export const HOOK_COMMAND = 'npx --yes github:yontanbe/skillguard hook';

const INSTRUCTIONS = `Before installing, cloning, or trusting a third-party skill, rule, hook, plugin, or MCP server, run:

\`\`\`bash
npx --yes github:yontanbe/skillguard <github-url-or-path>
\`\`\`

\`npx skillguard\` on the npm registry is coming soon and is not published yet.

- \`DO NOT INSTALL\` (exit 2): stop. Do not copy the package in or run its install command.
- \`SUSPICIOUS\` (exit 1): show the findings and wait for an explicit yes.
- \`SAFE\` (exit 0): static analysis only, not a guarantee.

Do not execute the package's hooks, postinstall, or a download piped into a shell while you review it.
`;

export const SKILL_MARKDOWN = `---
name: skillguard
description: Scan a third-party agent skill, Cursor rule pack, hook, or MCP server for trojanized code, lookalike names, and secret-stealing behavior before installing it. Use when the user wants to install, add, clone, or trust a skill, plugin, hook, or MCP server from GitHub or a local folder.
---

# Skillguard

Run Skillguard before installing any third-party skill, rule pack, hook, or MCP server. Do not install a package that scores DO NOT INSTALL. Skillguard only reads files. It does not execute the package.

## Command

\`\`\`bash
npx --yes github:yontanbe/skillguard --json <github-url-or-path>
\`\`\`

\`npx skillguard\` from the npm registry is coming soon and is not the install path yet.

In GitHub Actions, pin \`uses: yontanbe/skillguard@v0.1.0\`.

## Steps

1. Take the GitHub URL or local path. Do not run its install scripts, hooks, or postinstall.
2. Run the command above.
3. Quote each finding's file, line, and reason.
4. \`DO NOT INSTALL\`: stop.
5. \`SUSPICIOUS\`: wait for an explicit yes. Silence is not approval.
6. \`SAFE\`: say that a passing scan is not a guarantee, then install only if the user still wants to.
`;

export function isToolName(value: string): value is ToolName {
  return (TOOLS as readonly string[]).includes(value);
}

export interface PlannedFile {
  path: string;
  content: string;
  merge?: 'claude-settings' | 'marked-doc';
}

export function planIntegration(tool: ToolName, options: { root: string; home: string; global: boolean; hook: boolean }): PlannedFile[] {
  const base = options.global ? options.home : options.root;
  if (tool === 'claude') {
    const files: PlannedFile[] = [
      {
        path: path.join(base, '.claude', 'skills', 'skillguard', 'SKILL.md'),
        content: SKILL_MARKDOWN,
      },
    ];
    if (options.hook) {
      files.push({
        path: path.join(base, '.claude', 'settings.json'),
        content: hookCommandJson(),
        merge: 'claude-settings',
      });
    }
    return files;
  }
  if (tool === 'cursor') {
    return [
      {
        path: path.join(base, '.cursor', 'skills', 'skillguard', 'SKILL.md'),
        content: SKILL_MARKDOWN,
      },
      {
        path: path.join(base, '.cursor', 'rules', 'skillguard.mdc'),
        content: cursorRule(),
      },
    ];
  }
  if (tool === 'codex' || tool === 'agents') {
    return [{ path: path.join(options.root, 'AGENTS.md'), content: agentsSection(), merge: 'marked-doc' }];
  }
  if (tool === 'windsurf') {
    return [{ path: path.join(options.root, '.windsurf', 'rules', 'skillguard.md'), content: `# Skillguard\n\n${INSTRUCTIONS}` }];
  }
  if (tool === 'gemini') {
    return [{ path: path.join(options.root, 'GEMINI.md'), content: agentsSection(), merge: 'marked-doc' }];
  }
  return [{ path: path.join(options.root, '.github', 'copilot-instructions.md'), content: agentsSection(), merge: 'marked-doc' }];
}

export function cursorRule(): string {
  return `---
description: Scan third-party skills, rules, hooks, and MCP servers with Skillguard before installing them.
alwaysApply: true
---

${INSTRUCTIONS}`;
}

export function agentsSection(): string {
  return `<!-- skillguard:start -->
# Skillguard

${INSTRUCTIONS}
<!-- skillguard:end -->
`;
}

export function hookCommandJson(): string {
  return `${JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'Bash', hooks: [{ type: 'command', command: HOOK_COMMAND }] }] } }, null, 2)}\n`;
}

export function mergeMarkedDoc(existing: string | null, section: string): string {
  const block = section.trim() + '\n';
  if (!existing || !existing.trim()) return block;
  const pattern = /<!-- skillguard:start -->[\s\S]*?<!-- skillguard:end -->/;
  if (pattern.test(existing)) return existing.replace(pattern, block.trim());
  return `${existing.replace(/\s*$/, '')}\n\n${block}`;
}

export function mergeClaudeSettings(existing: string | null, hookCommand = HOOK_COMMAND): string {
  let parsed: Record<string, unknown> = {};
  if (existing && existing.trim()) {
    const value = JSON.parse(existing) as unknown;
    if (!value || typeof value !== 'object' || Array.isArray(value)) {
      throw new Error('Claude settings JSON must be an object.');
    }
    parsed = value as Record<string, unknown>;
  }
  const hooks = (parsed.hooks && typeof parsed.hooks === 'object' && !Array.isArray(parsed.hooks)
    ? { ...(parsed.hooks as Record<string, unknown>) }
    : {}) as Record<string, unknown>;
  const current = Array.isArray(hooks.PreToolUse) ? [...(hooks.PreToolUse as unknown[])] : [];
  const already = JSON.stringify(current).includes(hookCommand);
  if (!already) {
    current.push({ matcher: 'Bash', hooks: [{ type: 'command', command: hookCommand }] });
  }
  hooks.PreToolUse = current;
  parsed.hooks = hooks;
  return `${JSON.stringify(parsed, null, 2)}\n`;
}

export async function writeIntegration(files: PlannedFile[]): Promise<string[]> {
  const written: string[] = [];
  for (const file of files) {
    await mkdir(path.dirname(file.path), { recursive: true });
    let content = file.content;
    if (file.merge) {
      let existing: string | null;
      try {
        existing = await readFile(file.path, 'utf8');
      } catch {
        existing = null;
      }
      content = file.merge === 'claude-settings' ? mergeClaudeSettings(existing) : mergeMarkedDoc(existing, file.content);
    }
    await writeFile(file.path, content, 'utf8');
    written.push(file.path);
  }
  return written;
}
