import type { Finding, ScanInput, ScanResult, Severity } from '../types.js';
import { calibrateFindings } from './calibrate.js';
import { rules } from './rules/index.js';
import { scoreFindings } from './score.js';
import { SEVERITY_RANK } from './severity.js';
import { VERSION } from '../version.js';

const DISPLAY_CAP = 200;

export function scan(input: ScanInput): ScanResult {
  const started = Date.now();
  const files = [...input.files].sort((a, b) => a.path.localeCompare(b.path));
  const scoped: ScanInput = { ...input, files };
  const collected: Finding[] = [];
  for (const rule of rules) {
    collected.push(...rule.scan(scoped));
  }
  const deduped = calibrateFindings(dedupe(collected), files);
  deduped.sort(compareFindings);
  const { score, verdict } = scoreFindings(deduped);
  const notes = [...(input.notes ?? [])];
  const shown = deduped.slice(0, DISPLAY_CAP);
  if (deduped.length > DISPLAY_CAP) {
    notes.push(`${deduped.length - DISPLAY_CAP} additional findings were omitted from the report.`);
  }
  return {
    schemaVersion: 1,
    version: VERSION,
    target: input.rootLabel,
    verdict,
    score,
    findings: shown,
    stats: {
      filesScanned: files.length,
      rules: rules.length,
      durationMs: Date.now() - started,
      ruleIds: rules.map((rule) => rule.id),
    },
    forkResolution: input.meta?.forkResolution ?? 'not-github',
    notes,
  };
}

function dedupe(findings: Finding[]): Finding[] {
  const map = new Map<string, Finding>();
  for (const finding of findings) {
    const key = `${finding.ruleId}\0${finding.file}\0${finding.line}`;
    const previous = map.get(key);
    if (!previous || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[previous.severity]) {
      map.set(key, finding);
    }
  }
  return [...map.values()];
}

function compareFindings(a: Finding, b: Finding): number {
  const severity = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (severity !== 0) return severity;
  const file = a.file.localeCompare(b.file);
  if (file !== 0) return file;
  if (a.line !== b.line) return a.line - b.line;
  return a.ruleId.localeCompare(b.ruleId);
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { info: 0, low: 0, medium: 0, high: 0, critical: 0 };
  for (const finding of findings) counts[finding.severity] += 1;
  return counts;
}
