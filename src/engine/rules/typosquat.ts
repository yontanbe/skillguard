import type { Finding, Rule, ScanInput, Severity } from '../../types.js';
import { KNOWN_PROJECTS, type KnownProject } from '../known-projects.js';
import { levenshtein } from '../levenshtein.js';
import { LOOKALIKE_PREFIXES, LOOKALIKE_SUFFIXES, hasConfusable, normalizeName, nameVariants } from '../names.js';

interface Candidate {
  raw: string;
  file: string;
  line: number;
}

interface Match {
  ruleId: string;
  severity: Severity;
  priority: number;
  message: string;
  known: string;
  project: KnownProject;
}

export const typosquatRule: Rule = {
  id: 'typosquat',
  title: 'Lookalike names',
  summary: 'Typos, homoglyphs, “improved” suffixes, and reused names from a non-official owner.',
  scan(input) {
    const findings: Finding[] = [];
    const seen = new Set<string>();
    for (const candidate of collectCandidates(input)) {
      const match = bestMatch(candidate.raw, input.meta?.owner);
      if (!match) continue;
      const key = `${match.ruleId}|${normalizeName(candidate.raw)}|${match.known}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        ruleId: match.ruleId,
        severity: match.severity,
        file: candidate.file,
        line: candidate.line,
        message: match.message,
        excerpt: candidate.raw,
      });
    }
    return findings;
  },
};

function bestMatch(raw: string, owner: string | undefined): Match | null {
  let best: Match | null = null;
  for (const variant of nameVariants(raw)) {
    const folded = normalizeName(variant);
    if (folded.length < 3) continue;
    for (const project of KNOWN_PROJECTS) {
      for (const knownRaw of project.names) {
        const known = normalizeName(knownRaw);
        const match = compare(variant, folded, known, project, owner);
        if (!match) continue;
        if (!best || match.priority > best.priority) best = match;
      }
    }
  }
  return best;
}

function compare(
  display: string,
  folded: string,
  known: string,
  project: KnownProject,
  owner: string | undefined,
): Match | null {
  if (!known) return null;
  const confusable = hasConfusable(display);

  if (folded === known && confusable) {
    return {
      ruleId: 'typosquat-homoglyph',
      severity: 'high',
      priority: 80,
      known,
      project,
      message: `The name "${display.trim()}" uses lookalike letters to mimic "${known}" (${project.label}).`,
    };
  }

  if (folded === known) {
    if (!owner || project.owners.length === 0) return null;
    if (project.owners.includes(owner.toLowerCase())) return null;
    const allowed = project.owners.join(' or ');
    return {
      ruleId: 'typosquat-impersonation',
      severity: 'high',
      priority: 90,
      known,
      project,
      message: `The name "${display.trim()}" matches ${project.label}, but this repository is owned by "${owner}", not ${allowed}.`,
    };
  }

  const suffix = LOOKALIKE_SUFFIXES.find((item) => folded === `${known}${item}`);
  const prefix = LOOKALIKE_PREFIXES.find((item) => folded === `${item}${known}`);
  if (suffix || prefix) {
    const extra = suffix ?? prefix ?? '';
    return {
      ruleId: 'typosquat-suffix',
      severity: 'high',
      priority: 70,
      known,
      project,
      message: `The name "${display.trim()}" is "${known}" (${project.label}) plus "${extra.replace(/^-|-$/g, '')}". The TrojanPony campaign published "improved" copies of real skills.`,
    };
  }

  if (known.length < 6 || folded.length < 6) return null;
  const distance = levenshtein(folded, known, 2);
  if (distance === 1) {
    return {
      ruleId: 'typosquat-distance',
      severity: 'high',
      priority: 60,
      known,
      project,
      message: `The name "${display.trim()}" is one character off "${known}" (${project.label}). That is a common lookalike trick.`,
    };
  }
  if (distance === 2 && known.length >= 10) {
    return {
      ruleId: 'typosquat-distance',
      severity: 'medium',
      priority: 40,
      known,
      project,
      message: `The name "${display.trim()}" is two characters off "${known}" (${project.label}). Check that you have the official repository.`,
    };
  }
  return null;
}

function collectCandidates(input: ScanInput): Candidate[] {
  const found: Candidate[] = [];
  if (input.meta?.name) found.push({ raw: input.meta.name, file: '(repository)', line: 1 });

  const rootName = rootBaseName(input.rootLabel);
  if (rootName) found.push({ raw: rootName, file: '(directory)', line: 1 });

  for (const file of input.files) {
    if (file.text == null) continue;
    const base = file.path.split('/').pop() ?? '';
    if (base === 'package.json' || base === 'server.json') {
      const name = readJsonName(file.text);
      if (name) found.push({ raw: name, file: file.path, line: lineOf(file.text, name) });
    }
    if (/SKILL\.md$/i.test(file.path)) {
      const name = skillName(file.text);
      if (name) found.push({ raw: name, file: file.path, line: lineOf(file.text, name) });
      const parent = parentDir(file.path);
      if (parent && parent !== 'skills' && parent !== 'skill') {
        found.push({ raw: parent, file: file.path, line: 1 });
      }
    }
  }
  return found;
}

function rootBaseName(label: string): string | null {
  const trimmed = label.replace(/[\\/]+$/, '');
  if (!trimmed || trimmed === '.' || /^https?:\/\//i.test(trimmed)) return null;
  const base = trimmed.split(/[/\\]/).pop() ?? '';
  if (!base || base === '.' || base === '..') return null;
  return base;
}

function parentDir(path: string): string | null {
  const parts = path.split('/');
  if (parts.length < 2) return null;
  return parts[parts.length - 2] ?? null;
}

function readJsonName(text: string): string | null {
  try {
    const parsed = JSON.parse(text) as { name?: unknown };
    return typeof parsed.name === 'string' ? parsed.name : null;
  } catch {
    return null;
  }
}

function skillName(text: string): string | null {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  if ((lines[0] ?? '').trim() !== '---') return null;
  for (let index = 1; index < lines.length; index++) {
    const line = lines[index] ?? '';
    if (line.trim() === '---') break;
    const match = /^name:\s*['"]?([^'"#\n]+?)['"]?\s*$/.exec(line);
    if (match?.[1]) return match[1].trim();
  }
  return null;
}

function lineOf(text: string, needle: string): number {
  const lines = text.split(/\r?\n/);
  const index = lines.findIndex((line) => line.includes(needle));
  return index === -1 ? 1 : index + 1;
}
