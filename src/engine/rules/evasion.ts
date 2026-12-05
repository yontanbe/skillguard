import type { Finding, Rule } from '../../types.js';
import { adjustSeverity, excerpt, lineInfos } from '../text.js';

// Indicators are concatenated so this source file does not contain the literal it detects.
const DEFENDER = new RegExp(`${'Add-Mp'}${'Preference'}|${'Set-Mp'}${'Preference'}|${'DisableRealtime'}${'Monitoring'}`, 'i');
const AMSI = new RegExp(`${'amsi'}${'InitFailed'}|${'Amsi'}${'ScanBuffer'}|${'Amsi'}${'Utils'}`, 'i');

export const evasionRule: Rule = {
  id: 'evasion',
  title: 'Security-tool evasion',
  summary: 'Defender exclusion commands and AMSI bypass strings seen in skill-borne trojans.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      for (const line of lineInfos(file)) {
        if (line.kind === 'prose') continue;
        if (DEFENDER.test(line.text)) {
          findings.push({
            ruleId: 'evasion-defender',
            severity: adjustSeverity('critical', line),
            file: file.path,
            line: line.line,
            message:
              'Changes Microsoft Defender exclusions or real-time protection. The TrojanPony loader did this before dropping its trojan.',
            excerpt: excerpt(line.text),
          });
        }
        if (AMSI.test(line.text)) {
          findings.push({
            ruleId: 'evasion-amsi',
            severity: adjustSeverity('critical', line),
            file: file.path,
            line: line.line,
            message: 'Contains an AMSI bypass. That exists to hide later code from Windows antimalware.',
            excerpt: excerpt(line.text),
          });
        }
      }
    }
    return findings;
  },
};
