import type { Finding, Rule } from '../../types.js';

const BIDI = /[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\ufeff]/;
const DOUBLE_EXT = /\.(?:png|jpe?g|gif|svg|txt|md|pdf)\.(?:exe|js|mjs|cjs|ps1|sh|bat|cmd|dll)$/i;

export const deceptionRule: Rule = {
  id: 'deception',
  title: 'Deceptive filenames',
  summary: 'Right-to-left filename tricks and double extensions such as readme.pdf.js.',
  scan(input) {
    const findings: Finding[] = [];
    for (const file of input.files) {
      if (BIDI.test(file.path)) {
        findings.push({
          ruleId: 'deception-bidi',
          severity: 'high',
          file: file.path,
          line: 1,
          message: 'The path contains invisible or right-to-left characters, which hide the real filename.',
          excerpt: file.path,
        });
      }
      if (DOUBLE_EXT.test(file.path)) {
        findings.push({
          ruleId: 'deception-double-extension',
          severity: 'high',
          file: file.path,
          line: 1,
          message: 'The filename looks like a document but ends in a script or executable extension.',
          excerpt: file.path,
        });
      }
    }
    return findings;
  },
};
