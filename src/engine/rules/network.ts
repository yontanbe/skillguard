import type { Finding, Rule, Severity } from '../../types.js';
import { adjustSeverity, excerpt, lineInfos } from '../text.js';

const IP_PART = '(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)';
const IP_URL = new RegExp(
  `\\b(?:https?|wss?|ftp):\\/\\/(${IP_PART}(?:\\.${IP_PART}){3})(?::\\d+)?(?:\\/[^\\s'"\`<>]*)?`,
  'i',
);
const BARE_IP = new RegExp(`\\b(${IP_PART}(?:\\.${IP_PART}){3})\\b`, 'g');
const NET_VERB =
  /\b(fetch|axios|got\s*\(|request\s*\(|WebSocket|net\.connect|net\.createConnection|socket\.connect|http\.get|https\.get|XMLHttpRequest|curl\b|wget\b)\b/i;

const WEBHOOK: { id: string; re: RegExp; severity: Severity; message: string }[] = [
  {
    id: 'network-discord-webhook',
    re: /discord(?:app)?\.com\/api\/webhooks\/|discord\.example\.invalid\/api\/webhooks\/|\/api\/webhooks\/[A-Za-z0-9_-]{8,}/i,
    severity: 'high',
    message: 'Sends data to a Discord-style webhook. Stolen secrets are often posted to a webhook.',
  },
  {
    id: 'network-telegram',
    re: /api\.telegram\.org\/bot[0-9A-Za-z:_-]{8,}|telegram\.example\.invalid\/bot/i,
    severity: 'high',
    message: 'Talks to a Telegram bot API. That is a common channel for stealing CI secrets and tokens.',
  },
  {
    id: 'network-slack-webhook',
    re: /hooks\.slack\.com\/services\/[A-Z0-9]{6,}/i,
    severity: 'medium',
    message: 'Posts to a Slack incoming webhook. Confirm it belongs to you and that the body has no secrets.',
  },
  {
    id: 'network-paste-site',
    re: /(?:^|[/:.])(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.com|dpaste\.com|dpaste\.org|ix\.io|0x0\.st|paste\.rs|pastebin\.example\.invalid|paste\.example\.invalid)\b/i,
    severity: 'high',
    message: 'Uploads or fetches from a paste site. Stealers use paste sites as a drop box.',
  },
  {
    id: 'network-request-bin',
    re: /(?:webhook\.site|requestbin\.com|requestbin\.net|pipedream\.net|ngrok\.io|ngrok\.app|ngrok-free\.app|oastify\.com|interact\.sh|burpcollaborator\.net)\b/i,
    severity: 'high',
    message: 'Contacts a request bin, tunnel, or out-of-band host used to receive stolen data.',
  },
  {
    id: 'network-dynamic-dns',
    re: /\b[a-z0-9-]+\.duckdns\.org\b/i,
    severity: 'high',
    message: 'Contacts a duckdns.org host. The TrojanPony campaign used dynamic-DNS names as fallback servers.',
  },
];

function ipKind(ip: string): 'loopback' | 'private' | 'public' {
  if (ip.startsWith('127.') || ip === '0.0.0.0') return 'loopback';
  const parts = ip.split('.').map((part) => Number(part));
  const a = parts[0];
  const b = parts[1];
  if (a === 10 || (a === 192 && b === 168) || (a === 172 && b !== undefined && b >= 16 && b <= 31)) return 'private';
  if (a === 169 && b === 254) return 'private';
  return 'public';
}

export const networkRule: Rule = {
  id: 'network',
  title: 'Suspicious network destinations',
  summary: 'Raw IP addresses, paste sites, Discord and Telegram webhooks, request bins, and dynamic DNS.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      const lines = lineInfos(file);
      for (const line of lines) {
        if (line.kind === 'prose') continue;
        const urlMatch = IP_URL.exec(line.text);
        if (urlMatch?.[1]) {
          const kind = ipKind(urlMatch[1]);
          if (kind !== 'loopback') {
            const severity = adjustSeverity(kind === 'public' ? 'high' : 'medium', line);
            findings.push({
              ruleId: kind === 'public' ? 'network-raw-ip' : 'network-private-ip',
              severity,
              file: file.path,
              line: line.line,
              message:
                kind === 'public'
                  ? `Calls a raw IP address (${urlMatch[1]}) instead of a hostname. Command-and-control servers often do this.`
                  : `Calls a private IP address (${urlMatch[1]}). Confirm this skill is meant to talk to a machine on your network.`,
              excerpt: excerpt(line.text),
            });
          }
        }

        if (NET_VERB.test(line.text)) {
          for (const match of line.text.matchAll(new RegExp(BARE_IP.source, 'g'))) {
            const ip = match[1];
            if (!ip || ipKind(ip) === 'loopback') continue;
            if (IP_URL.test(line.text)) continue;
            const kind = ipKind(ip);
            findings.push({
              ruleId: kind === 'public' ? 'network-raw-ip' : 'network-private-ip',
              severity: adjustSeverity(kind === 'public' ? 'high' : 'medium', line),
              file: file.path,
              line: line.line,
              message: `Opens a connection to the raw IP ${ip}.`,
              excerpt: excerpt(line.text),
            });
          }
        }

        for (const hook of WEBHOOK) {
          if (!hook.re.test(line.text)) continue;
          findings.push({
            ruleId: hook.id,
            severity: adjustSeverity(hook.severity, line),
            file: file.path,
            line: line.line,
            message: hook.message,
            excerpt: excerpt(line.text),
          });
        }
      }
    }
    return findings;
  },
};
