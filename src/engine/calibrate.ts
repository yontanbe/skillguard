import type { Finding, SourceFile } from '../types.js';
import { capSeverity } from './severity.js';

const UNIT_TEST_PATH = /(?:^|\/)(?:__tests__|testdata|tests|test|e2e|spec)(?:\/|$)/i;
const UNIT_TEST_FILE = /(?:^|\/)[^/]*\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)[^/]*_test\.go$|(?:^|\/)test_[^/]+\.py$/i;

/** Quiet unit tests, detector source, and minified libraries without hiding a normal skill payload. */
export function calibrateFindings(findings: Finding[], files: SourceFile[]): Finding[] {
  const byPath = new Map(files.map((file) => [file.path, file]));
  const kept: Finding[] = [];
  for (const finding of findings) {
    if (isDetectorLine(finding.excerpt)) continue;
    if (finding.ruleId.startsWith('obfuscation-') && /\.d\.ts$/i.test(finding.file)) continue;
    let severity = finding.severity;
    if (UNIT_TEST_PATH.test(finding.file) || UNIT_TEST_FILE.test(finding.file)) {
      severity = capSeverity(severity, 'low');
    } else if (finding.ruleId === 'obfuscation-pipe-shell' && /(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i.test(finding.file)) {
      severity = capSeverity(severity, 'low');
    } else if (
      (finding.ruleId === 'network-slack-webhook' || finding.ruleId === 'network-telegram') &&
      /regexp\.MustCompile|RegexBasedDetector|secret_type/.test(byPath.get(finding.file)?.text ?? '')
    ) {
      severity = capSeverity(severity, 'low');
    } else if (finding.ruleId.startsWith('obfuscation-') && isMinified(byPath.get(finding.file))) {
      severity = capSeverity(severity, 'medium');
    }
    kept.push(severity === finding.severity ? finding : { ...finding, severity });
  }
  return kept;
}

function isDetectorLine(excerpt: string): boolean {
  return /\(\?:|new RegExp\(|regexp\.MustCompile|ruleId:|\\[bswd]\b|\[\^/.test(excerpt);
}

function isMinified(file: SourceFile | undefined): boolean {
  if (!file) return false;
  if (/\.min\.js$/i.test(file.path)) return true;
  if (!file.text) return false;
  let longest = 0;
  for (const line of file.text.split('\n')) {
    if (line.length > longest) longest = line.length;
  }
  return longest > 2000;
}
