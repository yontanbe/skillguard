import type { Finding, Severity, Verdict } from '../types.js';
import { SEVERITY_RANK, SEVERITY_WEIGHT } from './severity.js';

const DECAY = 0.55;

export function scoreFindings(findings: Finding[]): { score: number; verdict: Verdict } {
  const ranked = [...findings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  let score = 0;
  let factor = 1;
  for (const finding of ranked) {
    score += SEVERITY_WEIGHT[finding.severity] * factor;
    factor *= DECAY;
  }
  score = Math.round(Math.min(100, score));

  const highs = findings.filter((finding) => finding.severity === 'high').length;
  const criticals = findings.some((finding) => finding.severity === 'critical');
  if (criticals) score = Math.max(score, 80);
  else if (highs >= 2) score = Math.max(score, 62);

  return { score, verdict: verdictFor(score) };
}

export function verdictFor(score: number): Verdict {
  if (score >= 60) return 'DO NOT INSTALL';
  if (score >= 20) return 'SUSPICIOUS';
  return 'SAFE';
}

export function weightOf(severity: Severity): number {
  return SEVERITY_WEIGHT[severity];
}
