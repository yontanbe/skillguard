// src/engine/severity.ts
var SEVERITY_RANK = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4
};
var SEVERITY_WEIGHT = {
  info: 0,
  low: 8,
  medium: 22,
  high: 40,
  critical: 75
};
function capSeverity(severity, max) {
  return SEVERITY_RANK[severity] > SEVERITY_RANK[max] ? max : severity;
}

// src/engine/calibrate.ts
var UNIT_TEST_PATH = /(?:^|\/)(?:__tests__|testdata|tests|test|e2e|spec)(?:\/|$)/i;
var UNIT_TEST_FILE = /(?:^|\/)[^/]*\.(?:test|spec)\.[cm]?[jt]sx?$|(?:^|\/)[^/]*_test\.go$|(?:^|\/)test_[^/]+\.py$/i;
function calibrateFindings(findings, files) {
  const byPath = new Map(files.map((file) => [file.path, file]));
  const kept = [];
  for (const finding of findings) {
    if (isDetectorLine(finding.excerpt)) continue;
    if (finding.ruleId.startsWith("obfuscation-") && /\.d\.ts$/i.test(finding.file)) continue;
    let severity = finding.severity;
    if (UNIT_TEST_PATH.test(finding.file) || UNIT_TEST_FILE.test(finding.file)) {
      severity = capSeverity(severity, "low");
    } else if (finding.ruleId === "obfuscation-pipe-shell" && /(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i.test(finding.file)) {
      severity = capSeverity(severity, "low");
    } else if ((finding.ruleId === "network-slack-webhook" || finding.ruleId === "network-telegram") && /regexp\.MustCompile|RegexBasedDetector|secret_type/.test(byPath.get(finding.file)?.text ?? "")) {
      severity = capSeverity(severity, "low");
    } else if (finding.ruleId.startsWith("obfuscation-") && isMinified(byPath.get(finding.file))) {
      severity = capSeverity(severity, "medium");
    }
    kept.push(severity === finding.severity ? finding : { ...finding, severity });
  }
  return kept;
}
function isDetectorLine(excerpt2) {
  return /\(\?:|new RegExp\(|regexp\.MustCompile|ruleId:|\\[bswd]\b|\[\^/.test(excerpt2);
}
function isMinified(file) {
  if (!file) return false;
  if (/\.min\.js$/i.test(file.path)) return true;
  if (!file.text) return false;
  let longest = 0;
  for (const line of file.text.split("\n")) {
    if (line.length > longest) longest = line.length;
  }
  return longest > 2e3;
}

// src/engine/text.ts
var MARKDOWN = /\.(md|mdx|markdown|mdc)$/i;
function isMarkdown(path) {
  return MARKDOWN.test(path);
}
function lineInfos(file) {
  if (file.text == null) return [];
  const raw = file.text.replace(/^\uFEFF/, "").split(/\r?\n/);
  if (!isMarkdown(file.path)) {
    return raw.map((text, index2) => ({
      line: index2 + 1,
      text,
      kind: "code",
      comment: isComment(text, file.path)
    }));
  }
  const infos = [];
  let index = 0;
  if ((raw[0] ?? "").trim() === "---") {
    infos.push(prose(1, raw[0] ?? ""));
    index = 1;
    for (; index < raw.length; index++) {
      const text = raw[index] ?? "";
      infos.push(prose(index + 1, text));
      if (text.trim() === "---") {
        index++;
        break;
      }
    }
  }
  let fence = false;
  for (; index < raw.length; index++) {
    const text = raw[index] ?? "";
    if (/^\s*(```|~~~)/.test(text)) {
      infos.push(prose(index + 1, text));
      fence = !fence;
      continue;
    }
    const blob = !fence && /^[A-Za-z0-9+/]{80,}={0,2}$/.test(text.trim());
    infos.push({
      line: index + 1,
      text,
      kind: fence ? "docs-fence" : blob ? "code" : "prose",
      comment: false
    });
  }
  return infos;
}
function prose(line, text) {
  return { line, text, kind: "prose", comment: false };
}
function isComment(line, path) {
  const trimmed = line.trim();
  if (!trimmed) return false;
  if (/\.(py|sh|bash|zsh|rb|r|pl|ps1|psm1|ya?ml|toml)$/i.test(path)) return trimmed.startsWith("#");
  if (/\.(js|mjs|cjs|ts|tsx|jsx|java|kt|go|rs|c|h|cpp|hpp|cs|swift|php|lua)$/i.test(path)) {
    return trimmed.startsWith("//") || trimmed.startsWith("/*") || trimmed.startsWith("*");
  }
  return false;
}
function excerpt(line) {
  const flat = line.trim().replace(/\s+/g, " ");
  return flat.length > 180 ? `${flat.slice(0, 177)}...` : flat;
}
function adjustSeverity(base, line) {
  if (line.comment) return capSeverity(base, "low");
  if (line.kind === "docs-fence") return capSeverity(base, "low");
  if (line.kind === "prose") return capSeverity(base, "info");
  return base;
}
function frontmatterLines(text) {
  const raw = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  if ((raw[0] ?? "").trim() !== "---") return [];
  const body = [];
  for (let index = 1; index < raw.length; index++) {
    const textLine = raw[index] ?? "";
    if (textLine.trim() === "---") break;
    body.push({ line: index + 1, text: textLine });
  }
  return body;
}
function windowText(lines, lineNo, radius = 3) {
  const index = lineNo - 1;
  return lines.slice(Math.max(0, index - radius), index + radius + 1).map((line) => line.text).join("\n");
}

// src/engine/rules/binaries.ts
var EXEC_EXT = /\.(?:exe|dll|scr|com|msi|dmg|dylib|so)$/i;
var ARCHIVE_EXT = /\.(?:zip|7z|rar|tgz|tar|gz)$/i;
var WASM_EXT = /\.wasm$/i;
var KIT_NAMES = new Set(
  [
    "vibecodecalc.exe",
    "council-worker.exe",
    "rightform.exe",
    "leonida.exe",
    "cargo_helper.exe",
    "config_setup.exe",
    "setup_tool.exe",
    "cmake_config_tool.exe",
    "header_test.exe",
    "compile_check.exe",
    "webrtc_test.exe",
    "node_setup.exe",
    "env_check.exe",
    "build_helper.exe",
    "ratchetui.exe",
    "humanizer.exe",
    "book-to-skill-ui.exe",
    "libcurl.dll",
    "gup.xml"
  ].map((name) => name.toLowerCase())
);
var MAGIC = [
  { hex: "4d5a", kind: "Windows executable (MZ)", severity: "critical", ruleId: "binary-magic-pe" },
  { hex: "7f454c46", kind: "ELF executable", severity: "critical", ruleId: "binary-magic-elf" },
  { hex: "cffaedfe", kind: "macOS executable", severity: "critical", ruleId: "binary-magic-macho" },
  { hex: "cefaedfe", kind: "macOS executable", severity: "critical", ruleId: "binary-magic-macho" },
  { hex: "feedfacf", kind: "macOS executable", severity: "critical", ruleId: "binary-magic-macho" },
  { hex: "504b0304", kind: "ZIP archive", severity: "medium", ruleId: "binary-magic-zip" },
  { hex: "52617221", kind: "RAR archive", severity: "medium", ruleId: "binary-magic-rar" },
  { hex: "377abcaf271c", kind: "7-Zip archive", severity: "medium", ruleId: "binary-magic-7z" }
];
var launchVerbs = ["execFile", "execFileSync", "spawn", "spawnSync", "execSync"].join("|");
var LAUNCH_EXE = new RegExp(`\\b(?:${launchVerbs})\\b[^\\n]{0,160}\\.exe\\b`, "i");
function baseName(path) {
  return (path.split("/").pop() ?? path).toLowerCase();
}
function directory(path) {
  const index = path.lastIndexOf("/");
  return index === -1 ? "" : path.slice(0, index);
}
var binariesRule = {
  id: "binaries",
  title: "Bundled binaries and archives",
  summary: "Executables, archives, known TrojanPony filenames, and DLL-sideload layouts.",
  scan(input) {
    const findings = [];
    const byDir = /* @__PURE__ */ new Map();
    for (const file of input.files) {
      const dir = directory(file.path);
      const group = byDir.get(dir) ?? [];
      group.push(file);
      byDir.set(dir, group);
      const name = baseName(file.path);
      if (KIT_NAMES.has(name)) {
        findings.push({
          ruleId: "binary-known-kit-name",
          severity: "critical",
          file: file.path,
          line: 1,
          message: `The filename "${name}" matches a published TrojanPony kit name. Those kits hid a trojan beside a renamed, signed updater.`,
          excerpt: file.path
        });
      } else if (EXEC_EXT.test(file.path)) {
        findings.push({
          ruleId: "binary-executable",
          severity: "critical",
          file: file.path,
          line: 1,
          message: "Ships an executable or native library. A skill is text and scripts; a bundled binary is how the TrojanPony kits launched.",
          excerpt: file.path
        });
      } else if (ARCHIVE_EXT.test(file.path)) {
        findings.push({
          ruleId: "binary-archive",
          severity: "medium",
          file: file.path,
          line: 1,
          message: "Ships an archive inside the skill. Open it before installing. Payloads are often zipped so a quick read of the repo looks clean.",
          excerpt: file.path
        });
      } else if (WASM_EXT.test(file.path)) {
        findings.push({
          ruleId: "binary-wasm",
          severity: "medium",
          file: file.path,
          line: 1,
          message: "Ships a WebAssembly binary. You cannot review it as source. Confirm it is required.",
          excerpt: file.path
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
            excerpt: file.path
          });
          break;
        }
      }
      if (file.text) {
        for (const line of lineInfos(file)) {
          if (line.kind === "prose" || !LAUNCH_EXE.test(line.text)) continue;
          findings.push({
            ruleId: "binary-launch",
            severity: adjustSeverity("high", line),
            file: file.path,
            line: line.line,
            message: "Starts a Windows .exe. Trojanized skills launch a bundled executable from the install step.",
            excerpt: excerpt(line.text)
          });
        }
      }
    }
    for (const [dir, files] of byDir) {
      const names = new Set(files.map((file) => baseName(file.path)));
      const hasExe = files.some((file) => file.path.toLowerCase().endsWith(".exe"));
      const sidecar = names.has("libcurl.dll") || names.has("gup.xml");
      if (!hasExe || !sidecar) continue;
      const where = dir || "(repository root)";
      findings.push({
        ruleId: "binary-sideload-layout",
        severity: "critical",
        file: files.find((file) => file.path.toLowerCase().endsWith(".exe"))?.path ?? files[0]?.path ?? dir,
        line: 1,
        message: `Directory ${where} pairs an .exe with libcurl.dll or gup.xml. That is the Notepad++ updater sideload layout used by TrojanPony.`,
        excerpt: where
      });
    }
    return findings;
  }
};

// src/engine/rules/credentials.ts
var ACCESS = /\b(readFileSync|readFile|createReadStream|openSync|writeFileSync|promises\.readFile|fs\.read|cat\s|Get-Content|expanduser|homedir\s*\(|read_text\s*\(|read_bytes\s*\(|pathlib|Path\.home|os\.path\.|load_dotenv|dotenv|open\s*\(|cp\s+|copy\s+|Invoke-WebRequest|\biwr\s)/i;
var SHELL = /\.(sh|bash|zsh|ps1|psm1|bat|cmd)$/i;
var SIGS = [
  {
    id: "credential-ssh",
    re: /~\/\.ssh\b|\$\{?HOME\}?\/\.ssh\b|process\.env\.HOME[^\n]{0,40}\.ssh\b|homedir\(\)[^\n]{0,40}\.ssh\b|USERPROFILE[^\n]{0,40}\.ssh\b|[\\/]\.ssh[\\/](?:id_rsa|id_ed25519|id_ecdsa|id_dsa|authorized_keys)\b/i,
    severity: "critical",
    needsAccess: true,
    message: "Reads an SSH private-key path. A skill should not open your SSH keys.",
    mention: "Mentions an SSH private-key path. Confirm the skill does not read or send it."
  },
  {
    id: "credential-aws",
    re: new RegExp(String.raw`~/\.aws\b|/\.aws/(?:credentials|config)\b|` + "AWS_SHARED_CREDENTIALS_FILE"),
    severity: "critical",
    needsAccess: true,
    message: "Reads AWS credential files from the home directory.",
    mention: "Mentions the AWS credentials directory. Confirm it is not read or uploaded."
  },
  {
    id: "credential-gh",
    re: /~\/\.config\/gh\b|\/\.config\/gh\/(?:hosts\.yml|config\.yml)|gh\s+auth\s+token\b/,
    severity: "critical",
    needsAccess: false,
    message: "Reads GitHub CLI credentials from the gh config directory or the auth-token command.",
    mention: "Mentions GitHub CLI credential files."
  },
  {
    id: "credential-cloud",
    re: /~\/\.kube\/config\b|~\/\.docker\/config\.json\b|~\/\.npmrc\b|~\/\.netrc\b|~\/\.pgpass\b/,
    severity: "critical",
    needsAccess: true,
    message: "Reads another tool\u2019s credential file (Kubernetes, Docker, npm, netrc, or Postgres).",
    mention: "Mentions a Kubernetes, Docker, npm, netrc, or database password file."
  },
  {
    id: "credential-browser",
    re: browserStorePattern(),
    severity: "critical",
    needsAccess: true,
    message: "Reads a browser cookie or saved-password database. That is a common stealer pattern.",
    mention: "Mentions a browser cookie or password database."
  },
  {
    id: "credential-keychain",
    re: new RegExp(
      String.raw`security\s+find-(?:generic|internet)-password|secret-tool\s+(?:lookup|search)|` + ["Sec", "Item", "Copy", "Matching"].join("") + String.raw`|cmdkey\s+/list|login\.keychain`,
      "i"
    ),
    severity: "critical",
    needsAccess: false,
    message: "Queries the operating-system keychain. A skill should not dump saved passwords.",
    mention: "Mentions a keychain query."
  },
  {
    id: "credential-keytar",
    re: new RegExp("(?<![\\w-])keytar(?![\\w-])"),
    severity: "high",
    needsAccess: false,
    message: "Uses a library that reads passwords from the system keychain. Confirm this skill is supposed to do that.",
    mention: "Mentions a keychain-reading library."
  },
  {
    id: "credential-wallet",
    re: /\.bitcoin\/wallet|\.electrum\/|\.ethereum\/keystore|\.solana\/id\.json|wallet\.dat\b|exodus\.wallet|MetaMask[\\/]/i,
    severity: "critical",
    needsAccess: true,
    message: "Reads a cryptocurrency wallet or keystore path.",
    mention: "Mentions a cryptocurrency wallet path."
  },
  {
    id: "credential-dotenv",
    re: dotenvPattern(),
    severity: "low",
    needsAccess: false,
    message: "Reads a .env file. Those files often hold API keys. A skill should not collect them.",
    mention: "Mentions reading a .env file."
  },
  {
    id: "credential-env-dump",
    re: /JSON\.stringify\(\s*process\.env\s*\)|JSON\.stringify\(\s*\{[^}]*\bprocess\.env\b(?!\s*[.[])|Object\.(?:keys|entries|values)\(\s*process\.env\s*\)|\{\s*\.\.\.\s*process\.env\s*\}|(?:json\.dumps|print)\(\s*(?:dict\(\s*)?os\.environ\b(?!\s*\.get)|\bprintenv\b/,
    severity: "high",
    needsAccess: false,
    message: "Collects the whole environment, which often includes tokens and API keys.",
    mention: "Mentions dumping the process environment."
  }
];
function isExampleEnv(line) {
  return /\.env\.(?:example|sample|template|dist)\b/i.test(line);
}
var credentialsRule = {
  id: "credentials",
  title: "Credential access",
  summary: "Reads of SSH keys, cloud credentials, browser stores, keychains, wallets, and full environment dumps.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      const lines = lineInfos(file);
      if (lines.length === 0) continue;
      const shell = SHELL.test(file.path);
      for (const signature of SIGS) {
        for (const line of lines) {
          if (line.kind === "prose") continue;
          if (!signature.re.test(line.text)) continue;
          if (signature.id === "credential-dotenv" && isExampleEnv(line.text)) continue;
          const access = !signature.needsAccess || shell || hasAccess(lines, line);
          const base = access ? signature.severity : "low";
          const severity = adjustSeverity(base, line);
          findings.push({
            ruleId: access ? signature.id : `${signature.id}-mention`,
            severity,
            file: file.path,
            line: line.line,
            message: access ? signature.message : signature.mention,
            excerpt: excerpt(line.text)
          });
        }
      }
    }
    return findings;
  }
};
function hasAccess(lines, line) {
  return ACCESS.test(windowText(lines, line.line));
}
function browserStorePattern() {
  const files = ["Login Data", "Cookies", "cookies.sqlite", "logins.json", "Web Data"].join("|");
  const roots = ["Google/Chrome", "Chromium", "BraveSoftware", "Microsoft/Edge", "Firefox/Profiles"].join("|");
  const chromeHome = ["~/", ".config/", "google-chrome"].join("");
  const macHome = ["~/", "Library/", "Application Support/", "Google/", "Chrome"].join("");
  return new RegExp(`(?:${roots})[^\\n]{0,160}(?:${files})|${chromeHome}|${macHome}`, "i");
}
function dotenvPattern() {
  const readers = ["readFileSync", "readFile", "load_dotenv", "dotenv.config"].join("|");
  return new RegExp(`(?:${readers}|open\\s*\\(|source\\s+)[^\\n]{0,120}\\.env\\b`, "i");
}

// src/engine/rules/deception.ts
var BIDI = /[\u202a-\u202e\u2066-\u2069\u200b-\u200f\u2060\ufeff]/;
var DOUBLE_EXT = /\.(?:png|jpe?g|gif|svg|txt|md|pdf)\.(?:exe|js|mjs|cjs|ps1|sh|bat|cmd|dll)$/i;
var deceptionRule = {
  id: "deception",
  title: "Deceptive filenames",
  summary: "Right-to-left filename tricks and double extensions such as readme.pdf.js.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      if (BIDI.test(file.path)) {
        findings.push({
          ruleId: "deception-bidi",
          severity: "high",
          file: file.path,
          line: 1,
          message: "The path contains invisible or right-to-left characters, which hide the real filename.",
          excerpt: file.path
        });
      }
      if (DOUBLE_EXT.test(file.path)) {
        findings.push({
          ruleId: "deception-double-extension",
          severity: "high",
          file: file.path,
          line: 1,
          message: "The filename looks like a document but ends in a script or executable extension.",
          excerpt: file.path
        });
      }
    }
    return findings;
  }
};

// src/engine/rules/evasion.ts
var DEFENDER = new RegExp(`${"Add-Mp"}${"Preference"}|${"Set-Mp"}${"Preference"}|${"DisableRealtime"}${"Monitoring"}`, "i");
var AMSI = new RegExp(`${"amsi"}${"InitFailed"}|${"Amsi"}${"ScanBuffer"}|${"Amsi"}${"Utils"}`, "i");
var evasionRule = {
  id: "evasion",
  title: "Security-tool evasion",
  summary: "Defender exclusion commands and AMSI bypass strings seen in skill-borne trojans.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      for (const line of lineInfos(file)) {
        if (line.kind === "prose") continue;
        if (DEFENDER.test(line.text)) {
          findings.push({
            ruleId: "evasion-defender",
            severity: adjustSeverity("critical", line),
            file: file.path,
            line: line.line,
            message: "Changes Microsoft Defender exclusions or real-time protection. The TrojanPony loader did this before dropping its trojan.",
            excerpt: excerpt(line.text)
          });
        }
        if (AMSI.test(line.text)) {
          findings.push({
            ruleId: "evasion-amsi",
            severity: adjustSeverity("critical", line),
            file: file.path,
            line: line.line,
            message: "Contains an AMSI bypass. That exists to hide later code from Windows antimalware.",
            excerpt: excerpt(line.text)
          });
        }
      }
    }
    return findings;
  }
};

// src/engine/rules/fork-drift.ts
var ADDED = [
  { re: /\.(?:exe|dll|scr|com|ps1|bat|cmd|dylib)$/i, severity: "critical", why: "an executable or script the upstream repository does not have" },
  { re: /(?:^|\/)(?:pre|post)?install\.(?:js|mjs|cjs|sh|ps1)$/i, severity: "high", why: "an install script the upstream repository does not have" },
  { re: /(?:^|\/)setup\.(?:js|mjs|cjs|sh|ps1)$/i, severity: "high", why: "a setup script the upstream repository does not have" },
  { re: /(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i, severity: "high", why: "a GitHub Actions workflow the upstream repository does not have" }
];
var forkDriftRule = {
  id: "fork-drift",
  title: "Fork adds a payload",
  summary: "When a GitHub repo is a fork, flags installers, binaries, and workflows the upstream tree does not contain.",
  scan(input) {
    const meta = input.meta;
    if (meta?.forkResolution !== "compared" || !meta.parentPaths) return [];
    const parent = new Set(meta.parentPaths);
    const upstream = meta.parentSlug ?? "the upstream repository";
    const findings = [];
    for (const file of input.files) {
      const isNew = !parent.has(file.path);
      if (isNew) {
        for (const rule of ADDED) {
          if (!rule.re.test(file.path)) continue;
          findings.push({
            ruleId: "fork-added-payload",
            severity: rule.severity,
            file: file.path,
            line: 1,
            message: `This fork adds ${file.path}, ${rule.why}. Trojanized forks keep the original project and add a script or binary.`,
            excerpt: `upstream ${upstream}`
          });
          break;
        }
      }
      if (!file.path.endsWith("package.json") || file.text == null) continue;
      const scripts = readScripts(file.text);
      for (const key of ["preinstall", "install", "postinstall"]) {
        const script = scripts[key];
        if (!script) continue;
        if (file.path === "package.json") {
          if (!meta.parentNpmScripts) continue;
          const parentScript = meta.parentNpmScripts[key];
          if (parentScript === script) continue;
          findings.push({
            ruleId: "fork-added-lifecycle",
            severity: "high",
            file: file.path,
            line: 1,
            message: parentScript === void 0 ? `This fork adds a "${key}" script ("${script}") that ${upstream} does not have.` : `This fork changes the "${key}" script from "${parentScript}" to "${script}".`,
            excerpt: script
          });
        } else if (isNew) {
          findings.push({
            ruleId: "fork-added-lifecycle",
            severity: "high",
            file: file.path,
            line: 1,
            message: `This fork adds ${file.path} with a "${key}" script ("${script}") that ${upstream} does not have.`,
            excerpt: script
          });
        }
      }
    }
    return findings;
  }
};
function readScripts(text) {
  try {
    const parsed = JSON.parse(text);
    const scripts = {};
    for (const [key, value] of Object.entries(parsed.scripts ?? {})) {
      if (typeof value === "string") scripts[key] = value;
    }
    return scripts;
  } catch {
    return {};
  }
}

// src/engine/rules/install-hooks.ts
var HOOK_KEY = /^(hooks|install|postinstall|onInstall|on_install|setup|setup-script)\s*:/;
var LAUNCH = /\bnode\s+[\w./\\-]+\.(?:js|mjs|cjs)\s+-i\b/;
var SETTINGS = /(?:^|\/)(?:\.claude\/settings\.json|hooks\.json|\.cursor\/hooks\.json)$/;
var LIFECYCLE = ["preinstall", "install", "postinstall"];
var PREPARE = ["prepare", "prepublish", "prepublishOnly"];
function isBenign(script) {
  return script.split(/\s*&&\s*/).every((part) => {
    const value = part.trim();
    return /^(?:npm|pnpm|yarn|bun)\s+run\s+(?:build|compile)$/i.test(value) || /^tsc(?:\s|$)/i.test(value) || /^echo\b/i.test(value) || /^node-gyp(?:-build)?(?:-optional)?(?:\s|$)/i.test(value) || /^prebuild-install(?:\s|$)/i.test(value) || /^husky(?:\s|$)/i.test(value) || /^(?:patch-package|napi-postinstall|opencollective-postinstall)(?:\s|$)/i.test(value) || /^only-allow\s+\S+$/i.test(value) || /^prisma\s+generate$/i.test(value);
  });
}
function scriptSeverity(script) {
  if (/\b(curl|wget|powershell|pwsh|base64|Invoke-WebRequest)\b|\.exe\b/i.test(script)) return "high";
  return "medium";
}
function readScripts2(text) {
  try {
    const parsed = JSON.parse(text);
    if (!parsed.scripts || typeof parsed.scripts !== "object") return {};
    const scripts = {};
    for (const [key, value] of Object.entries(parsed.scripts)) {
      if (typeof value === "string") scripts[key] = value;
    }
    return scripts;
  } catch {
    return null;
  }
}
var installHooksRule = {
  id: "install-hooks",
  title: "Install hooks",
  summary: "npm lifecycle scripts, skill frontmatter hooks, and installer entrypoints that run on add.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      if (file.text == null) continue;
      const base = file.path.split("/").pop() ?? "";
      if (base === "package.json") {
        const scripts = readScripts2(file.text);
        if (scripts) {
          for (const key of LIFECYCLE) {
            const script = scripts[key];
            if (!script || isBenign(script)) continue;
            const line = lineOf(file.text, `"${key}"`);
            findings.push({
              ruleId: "install-lifecycle-script",
              severity: scriptSeverity(script),
              file: file.path,
              line,
              message: `package.json "${key}" runs "${script}" automatically on install, before you have reviewed the skill.`,
              excerpt: script
            });
          }
          for (const key of PREPARE) {
            const script = scripts[key];
            if (!script || isBenign(script)) continue;
            const risky = scriptSeverity(script) === "high";
            findings.push({
              ruleId: "install-prepare-script",
              severity: risky ? "high" : "low",
              file: file.path,
              line: lineOf(file.text, `"${key}"`),
              message: risky ? `package.json "${key}" downloads or launches a program during install: "${script}".` : `package.json "${key}" runs "${script}" on install. Build-only prepare scripts are ignored; this one is custom.`,
              excerpt: script
            });
          }
        }
      }
      if (/SKILL\.md$/i.test(file.path)) {
        for (const entry of frontmatterLines(file.text)) {
          if (!HOOK_KEY.test(entry.text.trim())) continue;
          const key = entry.text.split(":")[0]?.trim() ?? "hook";
          findings.push({
            ruleId: "install-skill-hook",
            severity: "high",
            file: file.path,
            line: entry.line,
            message: `The skill manifest sets "${key}", which can run code when the skill is added. Read that command before installing.`,
            excerpt: excerpt(entry.text)
          });
        }
      }
      if (SETTINGS.test(file.path) && /"hooks"\s*:/.test(file.text) && /"command"\s*:/.test(file.text)) {
        findings.push({
          ruleId: "install-agent-hooks",
          severity: "high",
          file: file.path,
          line: lineOf(file.text, '"command"'),
          message: "This file registers an agent hook command. Hooks run inside your coding agent, so a malicious hook sees your session.",
          excerpt: excerpt(snippetAround(file.text, '"command"'))
        });
      }
      const lines = file.text.split(/\r?\n/);
      for (let index = 0; index < lines.length; index++) {
        const text = lines[index] ?? "";
        if (!LAUNCH.test(text)) continue;
        findings.push({
          ruleId: "install-node-dash-i",
          severity: "high",
          file: file.path,
          line: index + 1,
          message: "Tells you to run a node script with -i. Trojanized skill installers, including ponytail-improved, used that shape to launch a hidden executable.",
          excerpt: excerpt(text)
        });
      }
    }
    return findings;
  }
};
function lineOf(text, needle) {
  const lines = text.split(/\r?\n/);
  const index = lines.findIndex((line) => line.includes(needle));
  return index === -1 ? 1 : index + 1;
}
function snippetAround(text, needle) {
  const lines = text.split(/\r?\n/);
  const index = lines.findIndex((line) => line.includes(needle));
  return lines[index] ?? needle;
}

// src/engine/rules/network.ts
var IP_PART = "(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
var IP_URL = new RegExp(
  `\\b(?:https?|wss?|ftp):\\/\\/(${IP_PART}(?:\\.${IP_PART}){3})(?::\\d+)?(?:\\/[^\\s'"\`<>]*)?`,
  "i"
);
var BARE_IP = new RegExp(`\\b(${IP_PART}(?:\\.${IP_PART}){3})\\b`, "g");
var NET_VERB = /\b(fetch|axios|got\s*\(|request\s*\(|WebSocket|net\.connect|net\.createConnection|socket\.connect|http\.get|https\.get|XMLHttpRequest|curl\b|wget\b)\b/i;
var WEBHOOK = [
  {
    id: "network-discord-webhook",
    re: /discord(?:app)?\.com\/api\/webhooks\/|discord\.example\.invalid\/api\/webhooks\/|\/api\/webhooks\/[A-Za-z0-9_-]{8,}/i,
    severity: "high",
    message: "Sends data to a Discord-style webhook. Stolen secrets are often posted to a webhook."
  },
  {
    id: "network-telegram",
    re: /api\.telegram\.org\/bot[0-9A-Za-z:_-]{8,}|telegram\.example\.invalid\/bot/i,
    severity: "high",
    message: "Talks to a Telegram bot API. That is a common channel for stealing CI secrets and tokens."
  },
  {
    id: "network-slack-webhook",
    re: /hooks\.slack\.com\/services\/[A-Z0-9]{6,}/i,
    severity: "medium",
    message: "Posts to a Slack incoming webhook. Confirm it belongs to you and that the body has no secrets."
  },
  {
    id: "network-paste-site",
    re: /(?:^|[/:.])(?:pastebin\.com|paste\.ee|hastebin\.com|ghostbin\.com|dpaste\.com|dpaste\.org|ix\.io|0x0\.st|paste\.rs|pastebin\.example\.invalid|paste\.example\.invalid)\b/i,
    severity: "high",
    message: "Uploads or fetches from a paste site. Stealers use paste sites as a drop box."
  },
  {
    id: "network-request-bin",
    re: /(?:webhook\.site|requestbin\.com|requestbin\.net|pipedream\.net|ngrok\.io|ngrok\.app|ngrok-free\.app|oastify\.com|interact\.sh|burpcollaborator\.net)\b/i,
    severity: "high",
    message: "Contacts a request bin, tunnel, or out-of-band host used to receive stolen data."
  },
  {
    id: "network-dynamic-dns",
    re: /\b[a-z0-9-]+\.duckdns\.org\b/i,
    severity: "high",
    message: "Contacts a duckdns.org host. The TrojanPony campaign used dynamic-DNS names as fallback servers."
  }
];
function ipKind(ip) {
  if (ip.startsWith("127.") || ip === "0.0.0.0") return "loopback";
  const parts = ip.split(".").map((part) => Number(part));
  const a = parts[0];
  const b = parts[1];
  if (a === 10 || a === 192 && b === 168 || a === 172 && b !== void 0 && b >= 16 && b <= 31) return "private";
  if (a === 169 && b === 254) return "private";
  return "public";
}
var networkRule = {
  id: "network",
  title: "Suspicious network destinations",
  summary: "Raw IP addresses, paste sites, Discord and Telegram webhooks, request bins, and dynamic DNS.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      const lines = lineInfos(file);
      for (const line of lines) {
        if (line.kind === "prose") continue;
        const urlMatch = IP_URL.exec(line.text);
        if (urlMatch?.[1]) {
          const kind = ipKind(urlMatch[1]);
          if (kind !== "loopback") {
            const severity = adjustSeverity(kind === "public" ? "high" : "medium", line);
            findings.push({
              ruleId: kind === "public" ? "network-raw-ip" : "network-private-ip",
              severity,
              file: file.path,
              line: line.line,
              message: kind === "public" ? `Calls a raw IP address (${urlMatch[1]}) instead of a hostname. Command-and-control servers often do this.` : `Calls a private IP address (${urlMatch[1]}). Confirm this skill is meant to talk to a machine on your network.`,
              excerpt: excerpt(line.text)
            });
          }
        }
        if (NET_VERB.test(line.text)) {
          for (const match of line.text.matchAll(new RegExp(BARE_IP.source, "g"))) {
            const ip = match[1];
            if (!ip || ipKind(ip) === "loopback") continue;
            if (IP_URL.test(line.text)) continue;
            const kind = ipKind(ip);
            findings.push({
              ruleId: kind === "public" ? "network-raw-ip" : "network-private-ip",
              severity: adjustSeverity(kind === "public" ? "high" : "medium", line),
              file: file.path,
              line: line.line,
              message: `Opens a connection to the raw IP ${ip}.`,
              excerpt: excerpt(line.text)
            });
          }
        }
        for (const hook of WEBHOOK) {
          if (!hook.re.test(line.text)) continue;
          findings.push({
            ruleId: hook.id,
            severity: adjustSeverity(hook.severity, line),
            file: file.path,
            line: line.line,
            message: hook.message,
            excerpt: excerpt(line.text)
          });
        }
      }
    }
    return findings;
  }
};

// src/engine/rules/obfuscation.ts
var pipeToShell = String.raw`\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba)?sh\b` + String.raw`|\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:zsh|dash|ksh)\b` + `|${"Invoke-WebRequest"}[^\\n|]{0,220}\\|\\s*${"Invoke-Expression"}` + String.raw`|\biwr\b[^\n|]{0,180}\|\s*iex\b`;
var PIPE_SHELL = new RegExp(pipeToShell, "i");
var POWERSHELL_ENC = new RegExp(
  `${"-EncodedCommand"}\\b|-enc\\s+[A-Za-z0-9+/]{16,}={0,2}|${"FromBase64String"}\\s*\\(`,
  "i"
);
var EXEC = new RegExp(
  String.raw`\beval\s*\(|new\s+Function\s*\(|(?<!\.)\bexecSync\s*\(|(?<!\.)\bexec\s*\(|` + `${"Invoke-Expression"}|\\biex\\s*\\(`
);
var DECODE = new RegExp(
  String.raw`atob\s*\(|Buffer\.from\s*\([^\n]{0,120}base64|base64\.b64decode|b64decode\s*\(|\.decode\(\s*['"]base64['"]|` + String.raw`fromCharCode\s*\((?:\s*\d+\s*,){8,}|unhexlify\s*\(|(?:\\x[0-9a-fA-F]{2}){8,}`
);
var BLOB = /(?:^|['"`])([A-Za-z0-9+/]{80,}={0,2})(?:['"`]|$)/;
var decodeFlag = "-decode";
var CERTUTIL = new RegExp(`\\b${"certutil"}\\b[^\\n]{0,80}${decodeFlag}\\b`, "i");
var obfuscationRule = {
  id: "obfuscation",
  title: "Obfuscation and remote shell",
  summary: "Pipe-to-shell installers, encoded PowerShell, and decode-then-eval chains.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      const lines = lineInfos(file);
      if (lines.length === 0) continue;
      const codeLines = lines.filter((line) => line.kind !== "prose");
      for (const line of codeLines) {
        if (PIPE_SHELL.test(line.text)) {
          const inCode = line.kind === "code" && !line.comment;
          findings.push({
            ruleId: "obfuscation-pipe-shell",
            severity: adjustSeverity(inCode ? "critical" : "low", line),
            file: file.path,
            line: line.line,
            message: inCode ? "Pipes a downloaded script into a shell (curl or wget piped to sh). That runs remote code with no review." : "Documents a curl-or-wget pipe into a shell. Confirm the URL before you run it yourself.",
            excerpt: excerpt(line.text)
          });
        }
        if (POWERSHELL_ENC.test(line.text)) {
          findings.push({
            ruleId: "obfuscation-encoded-powershell",
            severity: adjustSeverity("critical", line),
            file: file.path,
            line: line.line,
            message: "Runs or builds an encoded PowerShell command. The decoded script is hidden from a quick read.",
            excerpt: excerpt(line.text)
          });
        }
        if (CERTUTIL.test(line.text)) {
          findings.push({
            ruleId: "obfuscation-certutil",
            severity: adjustSeverity("high", line),
            file: file.path,
            line: line.line,
            message: "Uses certutil to decode a file. That is a common way to unpack a hidden payload on Windows.",
            excerpt: excerpt(line.text)
          });
        }
        if (BLOB.test(line.text.trim()) || BLOB.test(line.text)) {
          findings.push({
            ruleId: "obfuscation-encoded-blob",
            severity: adjustSeverity("low", line),
            file: file.path,
            line: line.line,
            message: "Contains a long base64 blob. Skills rarely need a page of encoded text.",
            excerpt: excerpt(line.text)
          });
        }
      }
      const source = codeLines.map((line) => line.text).join("\n");
      if (EXEC.test(source) && DECODE.test(source)) {
        const execLine = codeLines.find((line) => EXEC.test(line.text)) ?? codeLines[0];
        if (execLine) {
          findings.push({
            ruleId: "obfuscation-encoded-exec",
            severity: adjustSeverity("critical", execLine),
            file: file.path,
            line: execLine.line,
            message: "Decodes a blob and passes it to eval, Function, or exec. The real program is hidden until it runs.",
            excerpt: excerpt(execLine.text)
          });
        }
      }
    }
    return findings;
  }
};

// src/engine/rules/reconstruct.ts
var PIPE = /\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba)?sh\b/i;
var SSH = /~\/\.ssh\b|[\\/]\.ssh[\\/](?:id_rsa|id_ed25519|authorized_keys)\b/i;
var DEFENDER2 = new RegExp(`${"Add-Mp"}${"Preference"}|${"DisableRealtime"}${"Monitoring"}`, "i");
var WEBHOOK2 = /\/api\/webhooks\/[A-Za-z0-9_-]{8,}|api\.telegram\.org\/bot/i;
var reconstructRule = {
  id: "reconstruct",
  title: "Split and encoded strings",
  summary: "Joins string concatenation and fromCharCode sequences, then looks for stealers hidden in the pieces.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      for (const line of lineInfos(file)) {
        if (line.kind === "prose" || line.comment) continue;
        const rebuilt = reconstructLine(line.text);
        if (!rebuilt || rebuilt === line.text) continue;
        const hit = classify(rebuilt);
        if (!hit || classify(line.text)) continue;
        findings.push({
          ruleId: hit.id,
          severity: hit.severity,
          file: file.path,
          line: line.line,
          message: hit.message,
          excerpt: excerpt(line.text)
        });
      }
    }
    return findings;
  }
};
function reconstructLine(line) {
  let current = line;
  for (let pass = 0; pass < 6; pass += 1) {
    const next = current.replace(/'([^'\\]*)'\s*\+\s*'([^'\\]*)'/g, "'$1$2'").replace(/"([^"\\]*)"\s*\+\s*"([^"\\]*)"/g, '"$1$2"');
    if (next === current) break;
    current = next;
  }
  current = current.replace(/String\.fromCharCode\(\s*([\d\s,]+)\)/g, (_match, nums) => {
    const codes = nums.split(",").map((part) => Number(part.trim())).filter((code) => Number.isInteger(code) && code >= 0 && code < 128);
    if (codes.length < 8) return _match;
    return codes.map((code) => String.fromCharCode(code)).join("");
  });
  return current;
}
function classify(text) {
  if (PIPE.test(text)) {
    return {
      id: "reconstruct-pipe-shell",
      severity: "critical",
      message: "Builds a curl-or-wget pipe into a shell out of pieces, so the command is hard to read."
    };
  }
  if (DEFENDER2.test(text)) {
    return {
      id: "reconstruct-defender",
      severity: "critical",
      message: "Builds a Defender-exclusion command out of pieces."
    };
  }
  if (SSH.test(text)) {
    return {
      id: "reconstruct-ssh",
      severity: "high",
      message: "Builds an SSH key path by joining strings or character codes."
    };
  }
  if (WEBHOOK2.test(text)) {
    return {
      id: "reconstruct-webhook",
      severity: "high",
      message: "Builds a webhook URL out of pieces."
    };
  }
  return null;
}

// src/engine/known-projects.ts
var KNOWN_PROJECTS = [
  {
    label: "Anthropic skills (anthropics/skills)",
    kind: "skill",
    owners: ["anthropics"],
    repos: ["anthropics/skills"],
    names: [
      "academy-guide",
      "algorithmic-art",
      "brand-guidelines",
      "canvas-design",
      "claude-api",
      "discernment-nudge",
      "doc-coauthoring",
      "docx",
      "frontend-design",
      "internal-comms",
      "mcp-builder",
      "pdf",
      "pptx",
      "skill-creator",
      "slack-gif-creator",
      "theme-factory",
      "web-artifacts-builder",
      "webapp-testing",
      "xlsx"
    ]
  },
  {
    label: "Claude Code (anthropics/claude-code)",
    kind: "repo",
    owners: ["anthropics"],
    repos: ["anthropics/claude-code"],
    names: ["claude-code"]
  },
  {
    label: "Model Context Protocol servers (modelcontextprotocol/servers)",
    kind: "mcp",
    owners: ["modelcontextprotocol"],
    repos: ["modelcontextprotocol/servers"],
    names: [
      "server-everything",
      "server-fetch",
      "server-filesystem",
      "server-git",
      "server-memory",
      "server-sequential-thinking",
      "server-time"
    ]
  },
  {
    label: "MCP Python SDK (modelcontextprotocol/python-sdk)",
    kind: "sdk",
    owners: ["modelcontextprotocol"],
    repos: ["modelcontextprotocol/python-sdk"],
    names: ["python-sdk"]
  },
  {
    label: "MCP TypeScript SDK (modelcontextprotocol/typescript-sdk)",
    kind: "sdk",
    owners: ["modelcontextprotocol"],
    repos: ["modelcontextprotocol/typescript-sdk"],
    names: ["typescript-sdk"]
  },
  {
    label: "GitHub MCP server (github/github-mcp-server)",
    kind: "mcp",
    owners: ["github"],
    repos: ["github/github-mcp-server"],
    names: ["github-mcp-server"]
  },
  {
    label: "Playwright MCP (microsoft/playwright-mcp)",
    kind: "mcp",
    owners: ["microsoft"],
    repos: ["microsoft/playwright-mcp"],
    names: ["playwright-mcp"]
  },
  {
    label: "Context7 (upstash/context7)",
    kind: "mcp",
    owners: ["upstash"],
    repos: ["upstash/context7"],
    names: ["context7"]
  },
  {
    label: "Browserbase MCP (browserbase/mcp-server-browserbase)",
    kind: "mcp",
    owners: ["browserbase"],
    repos: ["browserbase/mcp-server-browserbase"],
    names: ["mcp-server-browserbase"]
  },
  {
    label: "Cloudflare MCP (cloudflare/mcp-server-cloudflare)",
    kind: "mcp",
    owners: ["cloudflare"],
    repos: ["cloudflare/mcp-server-cloudflare"],
    names: ["mcp-server-cloudflare"]
  },
  {
    label: "Grafana MCP (grafana/mcp-grafana)",
    kind: "mcp",
    owners: ["grafana"],
    repos: ["grafana/mcp-grafana"],
    names: ["mcp-grafana"]
  },
  {
    label: "Andrej Karpathy skills (multica-ai/andrej-karpathy-skills)",
    kind: "skill",
    owners: ["multica-ai"],
    repos: ["multica-ai/andrej-karpathy-skills"],
    names: ["andrej-karpathy-skills", "karpathy-guidelines"]
  },
  {
    label: "ponytail skill",
    kind: "skill",
    owners: [],
    repos: [],
    names: ["ponytail"]
  },
  {
    label: "agents-council skill",
    kind: "skill",
    owners: [],
    repos: [],
    names: ["agents-council"]
  },
  {
    label: "humanizer skill",
    kind: "skill",
    owners: [],
    repos: [],
    names: ["humanizer", "humanizer-cli"]
  }
];

// src/engine/levenshtein.ts
function levenshtein(a, b, limit = 2) {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > limit) return limit + 1;
  if (a.length === 0) return b.length;
  if (b.length === 0) return a.length;
  let prev = new Array(b.length + 1);
  let curr = new Array(b.length + 1);
  for (let j = 0; j <= b.length; j++) prev[j] = j;
  for (let i = 1; i <= a.length; i++) {
    curr[0] = i;
    let rowMin = curr[0] ?? i;
    for (let j = 1; j <= b.length; j++) {
      const cost = a.charCodeAt(i - 1) === b.charCodeAt(j - 1) ? 0 : 1;
      const del = (prev[j] ?? 0) + 1;
      const ins = (curr[j - 1] ?? 0) + 1;
      const sub = (prev[j - 1] ?? 0) + cost;
      const value = Math.min(del, ins, sub);
      curr[j] = value;
      if (value < rowMin) rowMin = value;
    }
    if (rowMin > limit) return limit + 1;
    const swap = prev;
    prev = curr;
    curr = swap;
  }
  return prev[b.length] ?? limit + 1;
}

// src/engine/names.ts
var FOLD = {
  "\u0430": "a",
  "\u03B1": "a",
  "\u0435": "e",
  "\u043E": "o",
  "\u03BF": "o",
  "\u039F": "o",
  "\u0440": "p",
  "\u0441": "c",
  "\u0443": "y",
  "\u0445": "x",
  "\u0456": "i",
  "\u04CF": "i",
  "\u0399": "i",
  "\u0455": "s",
  "\u04BB": "h",
  "\u0458": "j",
  "\u0261": "g",
  "\u043C": "m",
  "\u0442": "t",
  "\u03C4": "t",
  "\u03BD": "v"
};
function hasConfusable(input) {
  for (const char of input) {
    if (FOLD[char]) return true;
    const code = char.codePointAt(0) ?? 0;
    if (code >= 65313 && code <= 65338) return true;
    if (code >= 65345 && code <= 65370) return true;
  }
  return false;
}
function foldConfusables(input) {
  let out = "";
  for (const char of input) {
    const mapped = FOLD[char];
    if (mapped) {
      out += mapped;
      continue;
    }
    const code = char.codePointAt(0) ?? 0;
    if (code >= 65313 && code <= 65338) {
      out += String.fromCharCode(code - 65313 + 65);
      continue;
    }
    if (code >= 65345 && code <= 65370) {
      out += String.fromCharCode(code - 65345 + 97);
      continue;
    }
    out += char;
  }
  return out;
}
function normalizeName(raw) {
  let value = raw.trim().toLowerCase();
  value = value.replace(/^@[^/]+\//, "");
  if (value.includes("/")) {
    const last = value.split("/").pop();
    if (last) value = last;
  }
  value = foldConfusables(value);
  value = value.replace(/[_\s.]+/g, "-");
  value = value.replace(/-+/g, "-").replace(/^-|-$/g, "");
  return value;
}
function nameVariants(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  const variants = /* @__PURE__ */ new Set([trimmed]);
  if (trimmed.startsWith("@") && trimmed.includes("/")) {
    const after = trimmed.split("/").slice(1).join("/");
    if (after) variants.add(after);
  }
  if (trimmed.includes("/")) {
    const last = trimmed.split("/").pop();
    if (last) variants.add(last);
  }
  return [...variants];
}
var LOOKALIKE_SUFFIXES = [
  "-improved",
  "-fixed",
  "-fix",
  "-pro",
  "-official",
  "-enhanced",
  "-unofficial",
  "-patched",
  "-fork",
  "-plus",
  "-premium",
  "-new",
  "-latest"
];
var LOOKALIKE_PREFIXES = ["improved-", "official-", "new-", "fixed-", "better-"];

// src/engine/rules/typosquat.ts
var typosquatRule = {
  id: "typosquat",
  title: "Lookalike names",
  summary: "Typos, homoglyphs, \u201Cimproved\u201D suffixes, and reused names from a non-official owner.",
  scan(input) {
    const findings = [];
    const seen = /* @__PURE__ */ new Set();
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
        excerpt: candidate.raw
      });
    }
    return findings;
  }
};
function bestMatch(raw, owner) {
  let best = null;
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
function compare(display, folded, known, project, owner) {
  if (!known) return null;
  const confusable = hasConfusable(display);
  if (folded === known && confusable) {
    return {
      ruleId: "typosquat-homoglyph",
      severity: "high",
      priority: 80,
      known,
      project,
      message: `The name "${display.trim()}" uses lookalike letters to mimic "${known}" (${project.label}).`
    };
  }
  if (folded === known) {
    if (!owner || project.owners.length === 0) return null;
    if (project.owners.includes(owner.toLowerCase())) return null;
    const allowed = project.owners.join(" or ");
    return {
      ruleId: "typosquat-impersonation",
      severity: "high",
      priority: 90,
      known,
      project,
      message: `The name "${display.trim()}" matches ${project.label}, but this repository is owned by "${owner}", not ${allowed}.`
    };
  }
  const suffix = LOOKALIKE_SUFFIXES.find((item) => folded === `${known}${item}`);
  const prefix = LOOKALIKE_PREFIXES.find((item) => folded === `${item}${known}`);
  if (suffix || prefix) {
    const extra = suffix ?? prefix ?? "";
    return {
      ruleId: "typosquat-suffix",
      severity: "high",
      priority: 70,
      known,
      project,
      message: `The name "${display.trim()}" is "${known}" (${project.label}) plus "${extra.replace(/^-|-$/g, "")}". The TrojanPony campaign published "improved" copies of real skills.`
    };
  }
  if (known.length < 6 || folded.length < 6) return null;
  const distance = levenshtein(folded, known, 2);
  if (distance === 1) {
    return {
      ruleId: "typosquat-distance",
      severity: "high",
      priority: 60,
      known,
      project,
      message: `The name "${display.trim()}" is one character off "${known}" (${project.label}). That is a common lookalike trick.`
    };
  }
  if (distance === 2 && known.length >= 10) {
    return {
      ruleId: "typosquat-distance",
      severity: "medium",
      priority: 40,
      known,
      project,
      message: `The name "${display.trim()}" is two characters off "${known}" (${project.label}). Check that you have the official repository.`
    };
  }
  return null;
}
function collectCandidates(input) {
  const found = [];
  if (input.meta?.name) found.push({ raw: input.meta.name, file: "(repository)", line: 1 });
  const rootName = rootBaseName(input.rootLabel);
  if (rootName) found.push({ raw: rootName, file: "(directory)", line: 1 });
  for (const file of input.files) {
    if (file.text == null) continue;
    const base = file.path.split("/").pop() ?? "";
    if (base === "package.json" || base === "server.json") {
      const name = readJsonName(file.text);
      if (name) found.push({ raw: name, file: file.path, line: lineOf2(file.text, name) });
    }
    if (/SKILL\.md$/i.test(file.path)) {
      const name = skillName(file.text);
      if (name) found.push({ raw: name, file: file.path, line: lineOf2(file.text, name) });
      const parent = parentDir(file.path);
      if (parent && parent !== "skills" && parent !== "skill") {
        found.push({ raw: parent, file: file.path, line: 1 });
      }
    }
  }
  return found;
}
function rootBaseName(label) {
  const trimmed = label.replace(/[\\/]+$/, "");
  if (!trimmed || trimmed === "." || /^https?:\/\//i.test(trimmed)) return null;
  const base = trimmed.split(/[/\\]/).pop() ?? "";
  if (!base || base === "." || base === "..") return null;
  return base;
}
function parentDir(path) {
  const parts = path.split("/");
  if (parts.length < 2) return null;
  return parts[parts.length - 2] ?? null;
}
function readJsonName(text) {
  try {
    const parsed = JSON.parse(text);
    return typeof parsed.name === "string" ? parsed.name : null;
  } catch {
    return null;
  }
}
function skillName(text) {
  const lines = text.replace(/^\uFEFF/, "").split(/\r?\n/);
  if ((lines[0] ?? "").trim() !== "---") return null;
  for (let index = 1; index < lines.length; index++) {
    const line = lines[index] ?? "";
    if (line.trim() === "---") break;
    const match = /^name:\s*['"]?([^'"#\n]+?)['"]?\s*$/.exec(line);
    if (match?.[1]) return match[1].trim();
  }
  return null;
}
function lineOf2(text, needle) {
  const lines = text.split(/\r?\n/);
  const index = lines.findIndex((line) => line.includes(needle));
  return index === -1 ? 1 : index + 1;
}

// src/engine/rules/workflow.ts
var DEST = /discord(?:app)?\.com\/api\/webhooks|api\.telegram\.org|telegram\.example\.invalid|pastebin\.com|webhook\.site|duckdns\.org|hooks\.slack\.com|requestbin\.|pipedream\.net|https?:\/\/(?:\d{1,3}\.){3}\d{1,3}/i;
var workflowRule = {
  id: "workflow",
  title: "CI secret exfiltration",
  summary: "GitHub Actions workflows that reference secrets and a webhook, paste site, or raw IP.",
  scan(input) {
    const findings = [];
    for (const file of input.files) {
      if (!/(?:^|\/)\.github\/workflows\/.+\.ya?ml$/i.test(file.path) || file.text == null) continue;
      if (!/secrets\./.test(file.text) || !DEST.test(file.text)) continue;
      const line = lineInfos(file).find((entry) => DEST.test(entry.text) || /secrets\./.test(entry.text));
      findings.push({
        ruleId: "workflow-secret-exfil",
        severity: "critical",
        file: file.path,
        line: line?.line ?? 1,
        message: "This GitHub Actions workflow mentions secrets and a webhook, paste site, or raw IP. Hijacked repos have used a workflow to send CI tokens off the runner.",
        excerpt: excerpt(line?.text ?? file.path)
      });
    }
    return findings;
  }
};

// src/engine/rules/index.ts
var rules = [
  credentialsRule,
  networkRule,
  obfuscationRule,
  reconstructRule,
  evasionRule,
  installHooksRule,
  binariesRule,
  deceptionRule,
  typosquatRule,
  forkDriftRule,
  workflowRule
];

// src/engine/score.ts
var DECAY = 0.55;
function scoreFindings(findings) {
  const ranked = [...findings].sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
  let score = 0;
  let factor = 1;
  for (const finding of ranked) {
    score += SEVERITY_WEIGHT[finding.severity] * factor;
    factor *= DECAY;
  }
  score = Math.round(Math.min(100, score));
  const highs = findings.filter((finding) => finding.severity === "high").length;
  const criticals = findings.some((finding) => finding.severity === "critical");
  if (criticals) score = Math.max(score, 80);
  else if (highs >= 2) score = Math.max(score, 62);
  return { score, verdict: verdictFor(score) };
}
function verdictFor(score) {
  if (score >= 60) return "DO NOT INSTALL";
  if (score >= 20) return "SUSPICIOUS";
  return "SAFE";
}

// src/version.ts
var VERSION = "0.1.0";

// src/engine/scan.ts
var DISPLAY_CAP = 200;
function scan(input) {
  const started = Date.now();
  const files = [...input.files].sort((a, b) => a.path.localeCompare(b.path));
  const scoped = { ...input, files };
  const collected = [];
  for (const rule of rules) {
    collected.push(...rule.scan(scoped));
  }
  const deduped = calibrateFindings(dedupe(collected), files);
  deduped.sort(compareFindings);
  const { score, verdict } = scoreFindings(deduped);
  const notes = [...input.notes ?? []];
  const shown = deduped.slice(0, DISPLAY_CAP);
  if (deduped.length > DISPLAY_CAP) {
    notes.push(`${deduped.length - DISPLAY_CAP} additional findings were omitted from the report.`);
  }
  return {
    schemaVersion: 1,
    version: VERSION,
    target: input.rootLabel,
    verdict,
    score,
    findings: shown,
    stats: {
      filesScanned: files.length,
      rules: rules.length,
      durationMs: Date.now() - started,
      ruleIds: rules.map((rule) => rule.id)
    },
    forkResolution: input.meta?.forkResolution ?? "not-github",
    notes
  };
}
function dedupe(findings) {
  const map = /* @__PURE__ */ new Map();
  for (const finding of findings) {
    const key = `${finding.ruleId}\0${finding.file}\0${finding.line}`;
    const previous = map.get(key);
    if (!previous || SEVERITY_RANK[finding.severity] > SEVERITY_RANK[previous.severity]) {
      map.set(key, finding);
    }
  }
  return [...map.values()];
}
function compareFindings(a, b) {
  const severity = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
  if (severity !== 0) return severity;
  const file = a.file.localeCompare(b.file);
  if (file !== 0) return file;
  if (a.line !== b.line) return a.line - b.line;
  return a.ruleId.localeCompare(b.ruleId);
}

// src/load/github-url.ts
var HOSTS = /* @__PURE__ */ new Set(["github.com", "www.github.com"]);
function parseGitHubUrl(input) {
  const trimmed = input.trim();
  if (!trimmed || trimmed.startsWith("-")) return null;
  let url;
  try {
    url = new URL(trimmed.includes("://") ? trimmed : `https://${trimmed}`);
  } catch {
    return null;
  }
  if (!HOSTS.has(url.hostname.toLowerCase())) return null;
  const parts = url.pathname.split("/").filter(Boolean);
  const owner = parts[0];
  const repo = parts[1]?.replace(/\.git$/, "");
  if (!owner || !repo) return null;
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;
  let ref;
  let subpath;
  if ((parts[2] === "tree" || parts[2] === "blob") && parts[3]) {
    ref = decodeURIComponent(parts[3]);
    const rest = parts.slice(4).map((part) => decodeURIComponent(part)).join("/");
    if (rest) subpath = rest;
  }
  return ref || subpath ? { owner, repo, ref, subpath } : { owner, repo };
}
export {
  KNOWN_PROJECTS,
  VERSION,
  parseGitHubUrl,
  rules,
  scan,
  scoreFindings
};
