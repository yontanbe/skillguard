export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type Verdict = 'SAFE' | 'SUSPICIOUS' | 'DO NOT INSTALL';

export type FailOn = 'suspicious' | 'critical' | 'never';

export type ForkResolution = 'compared' | 'not-a-fork' | 'parent-unavailable' | 'not-github';

export interface Finding {
  ruleId: string;
  severity: Severity;
  file: string;
  line: number;
  message: string;
  excerpt: string;
}

/** One file from a skill checkout. `text` is null when the file is binary or skipped. */
export interface SourceFile {
  path: string;
  text: string | null;
  size: number;
  binary: boolean;
  headerHex: string;
}

export interface RepoMeta {
  slug?: string;
  owner?: string;
  name?: string;
  description?: string;
  isFork?: boolean;
  parentSlug?: string;
  parentPaths?: string[];
  /** Lifecycle scripts from the upstream root package.json, when a fork was compared. */
  parentNpmScripts?: Record<string, string>;
  forkResolution?: ForkResolution;
}

export interface ScanInput {
  files: SourceFile[];
  rootLabel: string;
  meta?: RepoMeta;
  notes?: string[];
}

export interface Rule {
  id: string;
  title: string;
  summary: string;
  scan(input: ScanInput): Finding[];
}

export interface ScanStats {
  filesScanned: number;
  rules: number;
  durationMs: number;
  ruleIds: string[];
}

export interface ScanResult {
  schemaVersion: 1;
  version: string;
  target: string;
  verdict: Verdict;
  score: number;
  findings: Finding[];
  stats: ScanStats;
  forkResolution: ForkResolution;
  notes: string[];
}
