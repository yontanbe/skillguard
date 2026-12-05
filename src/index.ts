export { scan } from './engine/scan.js';
export { scoreFindings } from './engine/score.js';
export { rules } from './engine/rules/index.js';
export { KNOWN_PROJECTS } from './engine/known-projects.js';
export { parseGitHubUrl } from './load/github-url.js';
export { VERSION } from './version.js';
export type {
  FailOn,
  Finding,
  RepoMeta,
  ScanInput,
  ScanResult,
  Severity,
  SourceFile,
  Verdict,
} from './types.js';
