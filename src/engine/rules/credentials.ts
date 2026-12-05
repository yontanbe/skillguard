import type { Finding, Rule, Severity } from '../../types.js';
import { adjustSeverity, excerpt, lineInfos, windowText, type LineInfo } from '../text.js';

interface Signature {
  id: string;
  re: RegExp;
  severity: Severity;
  needsAccess: boolean;
  message: string;
  mention: string;
}

const ACCESS =
  /\b(readFileSync|readFile|createReadStream|openSync|writeFileSync|promises\.readFile|fs\.read|cat\s|Get-Content|expanduser|homedir\s*\(|read_text\s*\(|read_bytes\s*\(|pathlib|Path\.home|os\.path\.|load_dotenv|dotenv|open\s*\(|cp\s+|copy\s+|Invoke-WebRequest|\biwr\s)/i;

const SHELL = /\.(sh|bash|zsh|ps1|psm1|bat|cmd)$/i;

const SIGS: Signature[] = [
  {
    id: 'credential-ssh',
    re: /~\/\.ssh\b|\$\{?HOME\}?\/\.ssh\b|process\.env\.HOME[^\n]{0,40}\.ssh\b|homedir\(\)[^\n]{0,40}\.ssh\b|USERPROFILE[^\n]{0,40}\.ssh\b|[\\/]\.ssh[\\/](?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys)\b/i,
    severity: 'critical',
    needsAccess: true,
    message: 'Reads an SSH private-key path. A skill should not open your SSH keys.',
    mention: 'Mentions an SSH private-key path. Confirm the skill does not read or send it.',
  },
  {
    id: 'credential-aws',
    re: new RegExp(String.raw`~/\.aws\b|/\.aws/(?:credentials|config)\b|` + 'AWS_' + 'SHARED_CREDENTIALS_FILE'),
    severity: 'critical',
    needsAccess: true,
    message: 'Reads AWS credential files from the home directory.',
    mention: 'Mentions the AWS credentials directory. Confirm it is not read or uploaded.',
  },
  {
    id: 'credential-gh',
    re: /~\/\.config\/gh\b|\/\.config\/gh\/(?:hosts\.yml|config\.yml)|gh\s+auth\s+token\b/,
    severity: 'critical',
    needsAccess: false,
    message: 'Reads GitHub CLI credentials from the gh config directory or the auth-token command.',
    mention: 'Mentions GitHub CLI credential files.',
  },
  {
    id: 'credential-cloud',
    re: /~\/\.kube\/config\b|~\/\.docker\/config\.json\b|~\/\.npmrc\b|~\/\.netrc\b|~\/\.pgpass\b/,
    severity: 'critical',
    needsAccess: true,
    message: 'Reads another tool’s credential file (Kubernetes, Docker, npm, netrc, or Postgres).',
    mention: 'Mentions a Kubernetes, Docker, npm, netrc, or database password file.',
  },
  {
    id: 'credential-browser',
    re: browserStorePattern(),
    severity: 'critical',
    needsAccess: true,
    message: 'Reads a browser cookie or saved-password database. That is a common stealer pattern.',
    mention: 'Mentions a browser cookie or password database.',
  },
  {
    id: 'credential-keychain',
    re: new RegExp(
      String.raw`security\s+find-(?:generic|internet)-password|secret-tool\s+(?:lookup|search)|` +
        ['Sec', 'Item', 'Copy', 'Matching'].join('') +
        String.raw`|cmdkey\s+/list|login\.keychain`,
      'i',
    ),
    severity: 'critical',
    needsAccess: false,
    message: 'Queries the operating-system keychain. A skill should not dump saved passwords.',
    mention: 'Mentions a keychain query.',
  },
  {
    id: 'credential-keytar',
    re: new RegExp('(?<![\\w-])' + 'key' + 'tar' + '(?![\\w-])'),
    severity: 'high',
    needsAccess: false,
    message: 'Uses a library that reads passwords from the system keychain. Confirm this skill is supposed to do that.',
    mention: 'Mentions a keychain-reading library.',
  },
  {
    id: 'credential-wallet',
    re: /\.bitcoin\/wallet|\.electrum\/|\.ethereum\/keystore|\.solana\/id\.json|wallet\.dat\b|exodus\.wallet|MetaMask[\\/]/i,
    severity: 'critical',
    needsAccess: true,
    message: 'Reads a cryptocurrency wallet or keystore path.',
    mention: 'Mentions a cryptocurrency wallet path.',
  },
  {
    id: 'credential-dotenv',
    re: dotenvPattern(),
    severity: 'low',
    needsAccess: false,
    message: 'Reads a .env file. Those files often hold API keys. A skill should not collect them.',
    mention: 'Mentions reading a .env file.',
  },
  {
    id: 'credential-env-dump',
    re: /JSON\.stringify\(\s*process\.env\s*\)|JSON\.stringify\(\s*\{[^}]*\bprocess\.env\b(?!\s*[.[])|Object\.(?:keys|entries|values)\(\s*process\.env\s*\)|\{\s*\.\.\.\s*process\.env\s*\}|(?:json\.dumps|print)\(\s*(?:dict\(\s*)?os\.environ\b(?!\s*\.get)|\bprintenv\b/,
    severity: 'high',
    needsAccess: false,
    message: 'Collects the whole environment, which often includes tokens and API keys.',
    mention: 'Mentions dumping the process environment.',
  },
];

function isExampleEnv(line: string): boolean {
  return /\.env\.(?:example|sample|template|dist)\b/i.test(line);
}

export const credentialsRule: Rule = {
  id: 'credentials',
  title: 'Credential access',
  summary: 'Reads of SSH keys, cloud credentials, browser stores, keychains, wallets, and full environment dumps.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      const lines = lineInfos(file);
      if (lines.length === 0) continue;
      const shell = SHELL.test(file.path);
      for (const signature of SIGS) {
        for (const line of lines) {
          if (line.kind === 'prose') continue;
          if (!signature.re.test(line.text)) continue;
          if (signature.id === 'credential-dotenv' && isExampleEnv(line.text)) continue;
          const access = !signature.needsAccess || shell || hasAccess(lines, line);
          const base: Severity = access ? signature.severity : 'low';
          const severity = adjustSeverity(base, line);
          findings.push({
            ruleId: access ? signature.id : `${signature.id}-mention`,
            severity,
            file: file.path,
            line: line.line,
            message: access ? signature.message : signature.mention,
            excerpt: excerpt(line.text),
          });
        }
      }
    }
    return findings;
  },
};

function hasAccess(lines: LineInfo[], line: LineInfo): boolean {
  return ACCESS.test(windowText(lines, line.line));
}

function browserStorePattern(): RegExp {
  const files = ['Login' + ' Data', 'Cook' + 'ies', 'cookies' + '.sqlite', 'logins' + '.json', 'Web' + ' Data'].join('|');
  const roots = ['Google/' + 'Chrome', 'Chromium', 'Brave' + 'Software', 'Microsoft/' + 'Edge', 'Firefox/' + 'Profiles'].join('|');
  const chromeHome = ['~/', '.config/', 'google-chrome'].join('');
  const macHome = ['~/', 'Library/', 'Application Support/', 'Google/', 'Chrome'].join('');
  return new RegExp(`(?:${roots})[^\\n]{0,160}(?:${files})|${chromeHome}|${macHome}`, 'i');
}

function dotenvPattern(): RegExp {
  const readers = ['read' + 'FileSync', 'read' + 'File', 'load_' + 'dotenv', 'dotenv' + '.config'].join('|');
  return new RegExp(`(?:${readers}|open\\s*\\(|source\\s+)[^\\n]{0,120}` + '\\.env\\b', 'i');
}
