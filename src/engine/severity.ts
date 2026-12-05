import type { Severity } from '../types.js';

export const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

/** First finding of a severity contributes this many points. Later findings decay. */
export const SEVERITY_WEIGHT: Record<Severity, number> = {
  info: 0,
  low: 8,
  medium: 22,
  high: 40,
  critical: 75,
};

export function capSeverity(severity: Severity, max: Severity): Severity {
  return SEVERITY_RANK[severity] > SEVERITY_RANK[max] ? max : severity;
}
