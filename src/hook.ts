import { exitCodeFor } from './exit-code.js';
import { scan } from './engine/scan.js';
import { loadTarget } from './load/target.js';

const PIPE = /\b(?:curl|wget)\b[^|\n]{0,240}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i;
const URL = /https?:\/\/github\.com\/[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/tree\/[^\s"'`]*)?/i;

export function commandFromHook(stdin: string): string {
  try {
    const payload = JSON.parse(stdin) as { tool_input?: { command?: unknown; file_path?: unknown } };
    const command = payload.tool_input?.command;
    if (typeof command === 'string') return command;
    const file = payload.tool_input?.file_path;
    return typeof file === 'string' ? file : '';
  } catch {
    return '';
  }
}

export function targetFromCommand(command: string): string | null {
  const match = URL.exec(command);
  return match ? match[0].replace(/\.git$/, '') : null;
}

export async function runHook(stdin: string, stderr: (text: string) => void, env: NodeJS.ProcessEnv): Promise<number> {
  const command = commandFromHook(stdin);
  if (!command) return 0;
  if (PIPE.test(command)) {
    stderr('Skillguard blocked a command that pipes a download into a shell.\n');
    return 2;
  }
  const target = targetFromCommand(command);
  if (!target) return 0;
  try {
    const input = await loadTarget(target, { token: env.GITHUB_TOKEN || env.GH_TOKEN });
    const result = scan(input);
    if (result.verdict === 'SAFE') return 0;
    const lines = result.findings.slice(0, 5).map((finding) => `${finding.severity} ${finding.file}:${finding.line} ${finding.message}`);
    stderr(`Skillguard ${result.verdict} (${result.score}/100) for ${target}\n${lines.join('\n')}\n`);
    return result.verdict === 'DO NOT INSTALL' ? exitCodeFor(result.verdict, 'critical') : 0;
  } catch (error) {
    stderr(`Skillguard could not scan ${target}: ${error instanceof Error ? error.message : String(error)}\n`);
    return 0;
  }
}
