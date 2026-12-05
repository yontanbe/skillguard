import type { FailOn } from './types.js';

export interface CliArgs {
  target?: string;
  json: boolean;
  failOn: FailOn;
  help: boolean;
  version: boolean;
  /** undefined means auto (color on a TTY, unless NO_COLOR). */
  color?: boolean;
}

export function parseArgs(argv: string[]): CliArgs {
  const args: CliArgs = { json: false, failOn: 'suspicious', help: false, version: false };
  const positionals: string[] = [];
  for (let index = 0; index < argv.length; index++) {
    const token = argv[index];
    if (token === undefined) continue;
    if (token === '--json') args.json = true;
    else if (token === '--help' || token === '-h') args.help = true;
    else if (token === '--version' || token === '-V') args.version = true;
    else if (token === '--no-color') args.color = false;
    else if (token === '--color') args.color = true;
    else if (token === '--fail-on' || token.startsWith('--fail-on=')) {
      const value = token === '--fail-on' ? argv[++index] : token.slice('--fail-on='.length);
      if (value !== 'suspicious' && value !== 'critical' && value !== 'never') {
        throw new Error('--fail-on must be suspicious, critical, or never.');
      }
      args.failOn = value;
    } else if (token.startsWith('-')) {
      throw new Error(`Unknown option ${token}.`);
    } else {
      positionals.push(token);
    }
  }
  if (positionals.length > 1) throw new Error('Pass one GitHub URL or local path.');
  args.target = positionals[0];
  return args;
}

export const HELP = `skillguard — scan an agent skill before you install it

Usage
  skillguard [options] <github-url | path>

Options
  --json              Machine-readable report on stdout
  --fail-on <level>   suspicious (default) | critical | never
  --color / --no-color
  -V, --version
  -h, --help

Exit codes
  0  Verdict is below the fail-on level
  1  SUSPICIOUS, and fail-on is suspicious
  2  DO NOT INSTALL
  3  The target could not be read

Examples
  skillguard ./some-skill
  skillguard https://github.com/anthropics/skills
  skillguard --json --fail-on critical ./some-skill

Skillguard only reads files. It does not install or execute the target.
A SAFE verdict is not a guarantee.
`;
