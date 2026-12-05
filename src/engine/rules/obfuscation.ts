import type { Finding, Rule } from '../../types.js';
import { adjustSeverity, excerpt, lineInfos } from '../text.js';

const pipeToShell =
  String.raw`\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba)?sh\b` +
  String.raw`|\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:zsh|dash|ksh)\b` +
  `|${'Invoke-Web' + 'Request'}[^\\n|]{0,220}\\|\\s*${'Invoke-' + 'Expression'}` +
  String.raw`|\biwr\b[^\n|]{0,180}\|\s*iex\b`;
const PIPE_SHELL = new RegExp(pipeToShell, 'i');

const POWERSHELL_ENC = new RegExp(
  `${'-Encoded' + 'Command'}\\b|-enc\\s+[A-Za-z0-9+/]{16,}={0,2}|${'FromBase' + '64String'}\\s*\\(`,
  'i',
);

const EXEC = new RegExp(
  String.raw`\beval\s*\(|new\s+Function\s*\(|(?<!\.)\bexecSync\s*\(|(?<!\.)\bexec\s*\(|` +
    `${'Invoke-' + 'Expression'}|\\biex\\s*\\(`,
);
const DECODE = new RegExp(
  String.raw`atob\s*\(|Buffer\.from\s*\([^\n]{0,120}base64|base64\.b64decode|b64decode\s*\(|\.decode\(\s*['"]base64['"]|` +
    String.raw`fromCharCode\s*\((?:\s*\d+\s*,){8,}|unhexlify\s*\(|(?:\\x[0-9a-fA-F]{2}){8,}`,
);

const BLOB = /(?:^|['"`])([A-Za-z0-9+/]{80,}={0,2})(?:['"`]|$)/;
const decodeFlag = '-' + 'decode';
const CERTUTIL = new RegExp(`\\b${'cert' + 'util'}\\b[^\\n]{0,80}${decodeFlag}\\b`, 'i');

export const obfuscationRule: Rule = {
  id: 'obfuscation',
  title: 'Obfuscation and remote shell',
  summary: 'Pipe-to-shell installers, encoded PowerShell, and decode-then-eval chains.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      const lines = lineInfos(file);
      if (lines.length === 0) continue;
      const codeLines = lines.filter((line) => line.kind !== 'prose');

      for (const line of codeLines) {
        if (PIPE_SHELL.test(line.text)) {
          const inCode = line.kind === 'code' && !line.comment;
          findings.push({
            ruleId: 'obfuscation-pipe-shell',
            severity: adjustSeverity(inCode ? 'critical' : 'low', line),
            file: file.path,
            line: line.line,
            message: inCode
              ? 'Pipes a downloaded script into a shell (curl or wget piped to sh). That runs remote code with no review.'
              : 'Documents a curl-or-wget pipe into a shell. Confirm the URL before you run it yourself.',
            excerpt: excerpt(line.text),
          });
        }
        if (POWERSHELL_ENC.test(line.text)) {
          findings.push({
            ruleId: 'obfuscation-encoded-powershell',
            severity: adjustSeverity('critical', line),
            file: file.path,
            line: line.line,
            message: 'Runs or builds an encoded PowerShell command. The decoded script is hidden from a quick read.',
            excerpt: excerpt(line.text),
          });
        }
        if (CERTUTIL.test(line.text)) {
          findings.push({
            ruleId: 'obfuscation-certutil',
            severity: adjustSeverity('high', line),
            file: file.path,
            line: line.line,
            message: 'Uses certutil to decode a file. That is a common way to unpack a hidden payload on Windows.',
            excerpt: excerpt(line.text),
          });
        }
        if (BLOB.test(line.text.trim()) || BLOB.test(line.text)) {
          findings.push({
            ruleId: 'obfuscation-encoded-blob',
            severity: adjustSeverity('medium', line),
            file: file.path,
            line: line.line,
            message: 'Contains a long base64 blob. Skills rarely need a page of encoded text.',
            excerpt: excerpt(line.text),
          });
        }
      }

      const source = codeLines.map((line) => line.text).join('\n');
      if (EXEC.test(source) && DECODE.test(source)) {
        const execLine = codeLines.find((line) => EXEC.test(line.text)) ?? codeLines[0];
        if (execLine) {
          findings.push({
            ruleId: 'obfuscation-encoded-exec',
            severity: adjustSeverity('critical', execLine),
            file: file.path,
            line: execLine.line,
            message: 'Decodes a blob and passes it to eval, Function, or exec. The real program is hidden until it runs.',
            excerpt: excerpt(execLine.text),
          });
        }
      }
    }
    return findings;
  },
};
