import type { FailOn, Finding, ScanResult, Severity, Verdict } from './types.js';
import { countBySeverity } from './engine/scan.js';
import { exitCodeFor } from './exit-code.js';

const LABELS: Record<Severity, string> = {
  critical: 'CRITICAL',
  high: 'HIGH',
  medium: 'MEDIUM',
  low: 'LOW',
  info: 'INFO',
};

export interface TextOptions {
  color: boolean;
}

export function formatText(result: ScanResult, options: TextOptions): string {
  const paint = options.color ? ansi : plain;
  const counts = countBySeverity(result.findings);
  const lines: string[] = [];
  lines.push(`${paint.bold}${paint.dim}skillguard ${result.version}${paint.reset}`);
  lines.push('');
  lines.push(`${paint.dim}Target${paint.reset}   ${result.target}`);
  lines.push(`${paint.dim}Verdict${paint.reset}  ${paintVerdict(result.verdict, paint)}`);
  lines.push(`${paint.dim}Score${paint.reset}    ${scoreBar(result.score, paint)}  ${result.score}/100`);
  lines.push(
    `${paint.dim}Scanned${paint.reset}  ${result.stats.filesScanned} files · ${result.stats.rules} rules · ${result.stats.durationMs}ms`,
  );
  if (result.forkResolution === 'compared') lines.push(`${paint.dim}Fork${paint.reset}     compared with upstream`);
  if (result.forkResolution === 'parent-unavailable') {
    lines.push(`${paint.dim}Fork${paint.reset}     upstream could not be compared`);
  }
  lines.push('');

  if (result.findings.length === 0) {
    lines.push('No findings.');
  } else {
    lines.push(`${paint.bold}Findings${paint.reset}  ${summaryCounts(counts, paint)}`);
    lines.push('');
    for (const finding of result.findings) {
      lines.push(formatFinding(finding, paint));
      lines.push('');
    }
  }

  if (result.notes.length > 0) {
    for (const note of result.notes) lines.push(`${paint.dim}Note${paint.reset}  ${note}`);
    lines.push('');
  }
  lines.push(
    `${paint.dim}Skillguard never executes scanned code. A SAFE verdict is not a guarantee.${paint.reset}`,
  );
  lines.push('');
  return lines.join('\n');
}

export interface JsonReport {
  schemaVersion: 1;
  ok: true;
  tool: 'skillguard';
  version: string;
  target: string;
  verdict: Verdict;
  score: number;
  failOn: FailOn;
  failed: boolean;
  findings: Finding[];
  stats: ScanResult['stats'];
  forkResolution: ScanResult['forkResolution'];
  notes: string[];
}

export function toJson(result: ScanResult, failOn: FailOn): JsonReport {
  return {
    schemaVersion: 1,
    ok: true,
    tool: 'skillguard',
    version: result.version,
    target: result.target,
    verdict: result.verdict,
    score: result.score,
    failOn,
    failed: exitCodeFor(result.verdict, failOn) !== 0,
    findings: result.findings,
    stats: result.stats,
    forkResolution: result.forkResolution,
    notes: result.notes,
  };
}

function formatFinding(finding: Finding, paint: Palette): string {
  const color = severityColor(finding.severity, paint);
  const where = `${finding.file}:${finding.line}`;
  return [
    `  ${color}${paint.bold}${LABELS[finding.severity].padEnd(8)}${paint.reset}  ${paint.dim}${finding.ruleId}${paint.reset}`,
    `  ${paint.bold}${where}${paint.reset}`,
    `  ${finding.message}`,
    `  ${paint.dim}${finding.excerpt}${paint.reset}`,
  ].join('\n');
}

function summaryCounts(counts: Record<Severity, number>, paint: Palette): string {
  const parts: string[] = [];
  for (const severity of ['critical', 'high', 'medium', 'low', 'info'] as const) {
    if (!counts[severity]) continue;
    parts.push(`${severityColor(severity, paint)}${counts[severity]} ${severity}${paint.reset}`);
  }
  return parts.join('  ');
}

function scoreBar(score: number, paint: Palette): string {
  const filled = Math.round(score / 10);
  const bar = `${'█'.repeat(filled)}${'░'.repeat(10 - filled)}`;
  if (score >= 60) return `${paint.red}${bar}${paint.reset}`;
  if (score >= 20) return `${paint.yellow}${bar}${paint.reset}`;
  return `${paint.green}${bar}${paint.reset}`;
}

function paintVerdict(verdict: Verdict, paint: Palette): string {
  if (verdict === 'DO NOT INSTALL') return `${paint.bold}${paint.red}${verdict}${paint.reset}`;
  if (verdict === 'SUSPICIOUS') return `${paint.bold}${paint.yellow}${verdict}${paint.reset}`;
  return `${paint.bold}${paint.green}${verdict}${paint.reset}`;
}

function severityColor(severity: Severity, paint: Palette): string {
  if (severity === 'critical' || severity === 'high') return paint.red;
  if (severity === 'medium') return paint.yellow;
  if (severity === 'low') return paint.cyan;
  return paint.dim;
}

interface Palette {
  reset: string;
  bold: string;
  dim: string;
  red: string;
  green: string;
  yellow: string;
  cyan: string;
}

const ansi: Palette = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  cyan: '\x1b[36m',
};

const plain: Palette = { reset: '', bold: '', dim: '', red: '', green: '', yellow: '', cyan: '' };
