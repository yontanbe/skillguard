import type { FailOn, Verdict } from './types.js';

/**
 * 0 below the threshold, 1 suspicious, 2 do-not-install.
 * Operational failures use 3 and are not decided here.
 */
export function exitCodeFor(verdict: Verdict, failOn: FailOn): number {
  if (failOn === 'never') return 0;
  if (verdict === 'DO NOT INSTALL') return 2;
  if (verdict === 'SUSPICIOUS' && failOn === 'suspicious') return 1;
  return 0;
}
