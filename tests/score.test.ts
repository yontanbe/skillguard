import { describe, expect, it } from 'vitest';
import { scoreFindings } from '../src/engine/score.js';
import type { Finding, Severity } from '../src/types.js';

function finding(severity: Severity): Finding {
  return { ruleId: severity, severity, file: 'a.js', line: 1, message: 'm', excerpt: 'e' };
}

describe('score', () => {
  it('maps empty, low, medium, high, and critical bands', () => {
    expect(scoreFindings([]).verdict).toBe('SAFE');
    expect(scoreFindings([finding('low')])).toMatchObject({ score: 8, verdict: 'SAFE' });
    expect(scoreFindings([finding('medium')])).toMatchObject({ score: 22, verdict: 'SUSPICIOUS' });
    expect(scoreFindings([finding('high')])).toMatchObject({ score: 40, verdict: 'SUSPICIOUS' });
    expect(scoreFindings([finding('critical')])).toMatchObject({ score: 80, verdict: 'DO NOT INSTALL' });
  });

  it('raises two high findings to do-not-install', () => {
    const result = scoreFindings([finding('high'), finding('high')]);
    expect(result.score).toBeGreaterThanOrEqual(62);
    expect(result.verdict).toBe('DO NOT INSTALL');
  });

  it('caps the score at 100', () => {
    const result = scoreFindings(Array.from({ length: 8 }, () => finding('critical')));
    expect(result.score).toBe(100);
  });
});
