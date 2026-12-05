import type { Finding, Rule, Severity, SourceFile } from '../../types.js';
import { adjustSeverity, excerpt, lineInfos } from '../text.js';

const EXEC_EXT = /\.(?:exe|dll|scr|com|msi|dmg|dylib|so)$/i;
const ARCHIVE_EXT = /\.(?:zip|7z|rar|tgz|tar|gz)$/i;
const WASM_EXT = /\.wasm$/i;

/** Public filenames from the TrojanPony write-up. Matching a name is not shipping the malware. */
const KIT_NAMES = new Set(
  [
    'vibecodecalc.exe',
    'council-worker.exe',
    'rightform.exe',
    'leonida.exe',
    'cargo_helper.exe',
    'config_setup.exe',
    'setup_tool.exe',
    'cmake_config_tool.exe',
    'header_test.exe',
    'compile_check.exe',
    'webrtc_test.exe',
    'node_setup.exe',
    'env_check.exe',
    'build_helper.exe',
    'ratchetui.exe',
    'humanizer.exe',
    'book-to-skill-ui.exe',
    'libcurl.dll',
    'gup.xml',
  ].map((name) => name.toLowerCase()),
);

const MAGIC: { hex: string; kind: string; severity: Severity; ruleId: string }[] = [
  { hex: '4d5a', kind: 'Windows executable (MZ)', severity: 'critical', ruleId: 'binary-magic-pe' },
  { hex: '7f454c46', kind: 'ELF executable', severity: 'critical', ruleId: 'binary-magic-elf' },
  { hex: 'cffaedfe', kind: 'macOS executable', severity: 'critical', ruleId: 'binary-magic-macho' },
  { hex: 'cefaedfe', kind: 'macOS executable', severity: 'critical', ruleId: 'binary-magic-macho' },
  { hex: 'feedfacf', kind: 'macOS executable', severity: 'critical', ruleId: 'binary-magic-macho' },
  { hex: '504b0304', kind: 'ZIP archive', severity: 'medium', ruleId: 'binary-magic-zip' },
  { hex: '52617221', kind: 'RAR archive', severity: 'medium', ruleId: 'binary-magic-rar' },
  { hex: '377abcaf271c', kind: '7-Zip archive', severity: 'medium', ruleId: 'binary-magic-7z' },
];

const launchVerbs = ['exec' + 'File', 'exec' + 'FileSync', 'sp' + 'awn', 'sp' + 'awnSync', 'exec' + 'Sync'].join('|');
const LAUNCH_EXE = new RegExp(`\\b(?:${launchVerbs})\\b[^\\n]{0,160}` + '\\.' + 'exe\\b', 'i');

function baseName(path: string): string {
  return (path.split('/').pop() ?? path).toLowerCase();
}

function directory(path: string): string {
  const index = path.lastIndexOf('/');
  return index === -1 ? '' : path.slice(0, index);
}

export const binariesRule: Rule = {
  id: 'binaries',
  title: 'Bundled binaries and archives',
  summary: 'Executables, archives, known TrojanPony filenames, and DLL-sideload layouts.',
  scan(input) {
    const findings: Finding[] = [];
    const byDir = new Map<string, SourceFile[]>();

    for (const file of input.files) {
      const dir = directory(file.path);
      const group = byDir.get(dir) ?? [];
      group.push(file);
      byDir.set(dir, group);

      const name = baseName(file.path);
      if (KIT_NAMES.has(name)) {
        findings.push({
          ruleId: 'binary-known-kit-name',
          severity: 'critical',
          file: file.path,
          line: 1,
          message: `The filename "${name}" matches a published TrojanPony kit name. Those kits hid a trojan beside a renamed, signed updater.`,
          excerpt: file.path,
        });
      } else if (EXEC_EXT.test(file.path)) {
        findings.push({
          ruleId: 'binary-executable',
          severity: 'critical',
          file: file.path,
          line: 1,
          message: 'Ships an executable or native library. A skill is text and scripts; a bundled binary is how the TrojanPony kits launched.',
          excerpt: file.path,
        });
      } else if (ARCHIVE_EXT.test(file.path)) {
        findings.push({
          ruleId: 'binary-archive',
          severity: 'medium',
          file: file.path,
          line: 1,
          message: 'Ships an archive inside the skill. Open it before installing. Payloads are often zipped so a quick read of the repo looks clean.',
          excerpt: file.path,
        });
      } else if (WASM_EXT.test(file.path)) {
        findings.push({
          ruleId: 'binary-wasm',
          severity: 'medium',
          file: file.path,
          line: 1,
          message: 'Ships a WebAssembly binary. You cannot review it as source. Confirm it is required.',
          excerpt: file.path,
        });
      }

      const extensionFlagged = KIT_NAMES.has(name) || EXEC_EXT.test(file.path) || ARCHIVE_EXT.test(file.path);
      if (!extensionFlagged && file.headerHex) {
        const hex = file.headerHex.toLowerCase();
        for (const magic of MAGIC) {
          if (!hex.startsWith(magic.hex)) continue;
          findings.push({
            ruleId: magic.ruleId,
            severity: magic.severity,
            file: file.path,
            line: 1,
            message: `File contents are a ${magic.kind}, but the filename does not say so.`,
            excerpt: file.path,
          });
          break;
        }
      }

      if (file.text) {
        for (const line of lineInfos(file)) {
          if (line.kind === 'prose' || !LAUNCH_EXE.test(line.text)) continue;
          findings.push({
            ruleId: 'binary-launch',
            severity: adjustSeverity('high', line),
            file: file.path,
            line: line.line,
            message: 'Starts a Windows .exe. Trojanized skills launch a bundled executable from the install step.',
            excerpt: excerpt(line.text),
          });
        }
      }
    }

    for (const [dir, files] of byDir) {
      const names = new Set(files.map((file) => baseName(file.path)));
      const hasExe = files.some((file) => file.path.toLowerCase().endsWith('.exe'));
      const sidecar = names.has('libcurl.dll') || names.has('gup.xml');
      if (!hasExe || !sidecar) continue;
      const where = dir || '(repository root)';
      findings.push({
        ruleId: 'binary-sideload-layout',
        severity: 'critical',
        file: files.find((file) => file.path.toLowerCase().endsWith('.exe'))?.path ?? files[0]?.path ?? dir,
        line: 1,
        message: `Directory ${where} pairs an .exe with libcurl.dll or gup.xml. That is the Notepad++ updater sideload layout used by TrojanPony.`,
        excerpt: where,
      });
    }

    return findings;
  },
};
