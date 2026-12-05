import { realpathSync } from 'node:fs';
import os from 'node:os';
import { pathToFileURL } from 'node:url';
import { parseArgs, HELP } from './args.js';
import { exitCodeFor } from './exit-code.js';
import { scan } from './engine/scan.js';
import { runHook } from './hook.js';
import { isToolName, planIntegration, writeIntegration, type ToolName } from './integrate.js';
import { loadInstalled } from './load/installed.js';
import { loadTarget } from './load/target.js';
import { formatText, toJson } from './report.js';
import { VERSION } from './version.js';

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: NodeJS.ProcessEnv;
  isTTY: boolean;
  stdin?: string;
}

export async function main(argv: string[], io?: Partial<Io>): Promise<number> {
  const stdout = io?.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = io?.stderr ?? ((text: string) => process.stderr.write(text));
  const env = io?.env ?? process.env;
  const isTTY = io?.isTTY ?? Boolean(process.stdout.isTTY);

  if (argv[0] === 'init') return runInit(env, stdout, stderr);
  if (argv[0] === 'install-integration') return runInstall(argv.slice(1), env, stdout, stderr);
  if (argv[0] === 'hook') {
    const stdin = io?.stdin ?? (await readStdin());
    return runHook(stdin, stderr, env);
  }
  const scanArgv = argv[0] === 'scan' ? argv.slice(1) : argv;

  let args;
  try {
    args = parseArgs(scanArgv);
  } catch (error) {
    stderr(`${messageOf(error)}\n\n${HELP}`);
    return 3;
  }
  if (args.help) {
    stdout(HELP);
    return 0;
  }
  if (args.version) {
    stdout(`${VERSION}\n`);
    return 0;
  }
  if (!args.target && !args.installed) {
    stderr(`Missing target.\n\n${HELP}`);
    return 3;
  }

  const color = args.color ?? (isTTY && !env.NO_COLOR);
  try {
    const input = args.installed
      ? await loadInstalled(env, process.platform)
      : await loadTarget(args.target ?? '', { token: env.GITHUB_TOKEN || env.GH_TOKEN });
    const result = scan(input);
    if (args.json) {
      stdout(`${JSON.stringify(toJson(result, args.failOn), null, 2)}\n`);
      stderr(`${result.verdict}  score ${result.score}/100  ${result.findings.length} findings\n`);
    } else {
      stdout(formatText(result, { color }));
    }
    return exitCodeFor(result.verdict, args.failOn);
  } catch (error) {
    const message = messageOf(error);
    if (args.json) {
      stdout(`${JSON.stringify({ schemaVersion: 1, ok: false, tool: 'skillguard', error: message }, null, 2)}\n`);
    }
    stderr(`skillguard: ${message}\n`);
    return 3;
  }
}

async function runInit(env: NodeJS.ProcessEnv, stdout: (text: string) => void, stderr: (text: string) => void): Promise<number> {
  try {
    const written = await writeIntegration(planIntegration('agents', locations(env, false)));
    stdout(`Wrote ${written.join(', ')}\n`);
    stdout('Install a tool-specific file with: skillguard install-integration <claude|cursor|codex|windsurf|gemini|copilot>\n');
    return 0;
  } catch (error) {
    stderr(`skillguard: ${messageOf(error)}\n`);
    return 3;
  }
}

async function runInstall(argv: string[], env: NodeJS.ProcessEnv, stdout: (text: string) => void, stderr: (text: string) => void): Promise<number> {
  const tool = argv.find((token) => !token.startsWith('--'));
  if (!tool || !isToolName(tool)) {
    stderr(`Usage: skillguard install-integration <${'claude|cursor|codex|windsurf|gemini|copilot|agents'}>\n`);
    return 3;
  }
  try {
    const written = await writeIntegration(planIntegration(tool as ToolName, locations(env, argv.includes('--global'), !argv.includes('--no-hook'))));
    for (const file of written) stdout(`${file}\n`);
    return 0;
  } catch (error) {
    stderr(`skillguard: ${messageOf(error)}\n`);
    return 3;
  }
}

function locations(env: NodeJS.ProcessEnv, global: boolean, hook = true) {
  return {
    root: env.SKILLGUARD_CWD || process.cwd(),
    home: env.HOME || env.USERPROFILE || os.homedir(),
    global,
    hook,
  };
}

function readStdin(): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    process.stdin.on('data', (chunk: Buffer) => chunks.push(chunk));
    process.stdin.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    process.stdin.on('error', reject);
  });
}

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

const entry = process.argv[1];
let entryUrl = '';
if (entry) {
  try {
    entryUrl = pathToFileURL(realpathSync(entry)).href;
  } catch {
    entryUrl = pathToFileURL(entry).href;
  }
}
if (entry && import.meta.url === entryUrl) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error: unknown) => {
      process.stderr.write(`skillguard: ${messageOf(error)}\n`);
      process.exit(3);
    },
  );
}
