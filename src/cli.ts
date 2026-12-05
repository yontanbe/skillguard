import { pathToFileURL } from 'node:url';
import { parseArgs, HELP } from './args.js';
import { exitCodeFor } from './exit-code.js';
import { scan } from './engine/scan.js';
import { loadTarget } from './load/target.js';
import { formatText, toJson } from './report.js';
import { VERSION } from './version.js';

export interface Io {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  env: NodeJS.ProcessEnv;
  isTTY: boolean;
}

export async function main(argv: string[], io?: Partial<Io>): Promise<number> {
  const stdout = io?.stdout ?? ((text: string) => process.stdout.write(text));
  const stderr = io?.stderr ?? ((text: string) => process.stderr.write(text));
  const env = io?.env ?? process.env;
  const isTTY = io?.isTTY ?? Boolean(process.stdout.isTTY);

  let args;
  try {
    args = parseArgs(argv);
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
  if (!args.target) {
    stderr(`Missing target.\n\n${HELP}`);
    return 3;
  }

  const color = args.color ?? (isTTY && !env.NO_COLOR);
  try {
    const input = await loadTarget(args.target, { token: env.GITHUB_TOKEN || env.GH_TOKEN });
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

function messageOf(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

const entry = process.argv[1];
if (entry && import.meta.url === pathToFileURL(entry).href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (error: unknown) => {
      process.stderr.write(`skillguard: ${messageOf(error)}\n`);
      process.exit(3);
    },
  );
}
