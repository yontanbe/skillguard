import type { Finding, Rule } from '../../types.js';
import { excerpt, lineInfos } from '../text.js';

const DEST =
  /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org|telegram\.example\.invalid|pastebin\.com|webhook\.site|duckdns\.org|hooks\.slack\.com|requestbin\.|pipedream\.net|https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/i;

export const workflowRule: Rule = {
  id: 'workflow',
  title: 'CI secret exfiltration',
  summary: 'GitHub Actions workflows that reference secrets and a webhook, paste site, or raw IP.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      if (!/(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i.test(file.path) || file.text == null) continue;
      if (!/secrets\./.test(file.text) || !DEST.test(file.text)) continue;
      const line = lineInfos(file).find((entry) => DEST.test(entry.text) || /secrets\./.test(entry.text));
      findings.push({
        ruleId: 'workflow-secret-exfil',
        severity: 'critical',
        file: file.path,
        line: line?.line ?? 1,
        message:
          'This GitHub Actions workflow mentions secrets and a webhook, paste site, or raw IP. Hijacked repos have used a workflow to send CI tokens off the runner.',
        excerpt: excerpt(line?.text ?? file.path),
      });
    }
    return findings;
  },
};
