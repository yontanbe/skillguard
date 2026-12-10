# Skillguard

One command. A verdict. No execution.

## Guides and website

- Website and demo: https://yontanbe.github.io/skillguard/
- Full guide in English: https://jonathanai.io/blog/skillguard-scan-ai-skills-mcp
- מדריך מלא בעברית: https://theailazyleader.com/he/blog/skillguard-scan-skills-mcp-guide-hebrew
- More free tools: https://github.com/yontanbe/free-tools

## What it does

Skillguard reads a Claude Code skill, a Cursor rule or skill, an MCP server, a hook, or any `SKILL.md` package and reports whether it looks safe to install. It is a static check for the lookalike and trojanized repos used in the [TrojanPony](https://www.air.security/blog-posts/trojanpony) campaign: an innocent README, a familiar name, and a hidden stealer.

It does not run the code it scans. The result is `SAFE`, `SUSPICIOUS`, or `DO NOT INSTALL`, a score from 0 to 100, and findings with a file, a line, and a plain-English reason.

**Try it:** [yontanbe.github.io/skillguard](https://yontanbe.github.io/skillguard/)

![An innocent PDF skill README beside a red Do not install card](docs/site-split.png)

![Skillguard CLI printing DO NOT INSTALL with file and line findings](docs/cli.png)

![The demo switching from a safe sample to a do-not-install sample](docs/demo.gif)

The samples in those pictures are inert fixtures. The webhook host is `example.invalid`. The “executable” is a text file.

## Install

Node.js 20 or newer. The same command works in a macOS Terminal, Linux shell, Windows PowerShell, and Windows Command Prompt. `npx skillguard` on the npm registry is coming soon and is not published yet.

```bash
npx --yes github:yontanbe/skillguard <github-url-or-path>
```

Examples:

```bash
npx --yes github:yontanbe/skillguard https://github.com/anthropics/skills/tree/main/skills/pdf
npx --yes github:yontanbe/skillguard .\some-skill
npx --yes github:yontanbe/skillguard --installed
```

From a checkout of this repo, `npm install`, `npm run build`, then `node dist/cli.js` is the same program. There are no runtime dependencies.

## Usage

```bash
npx --yes github:yontanbe/skillguard ./some-skill
npx --yes github:yontanbe/skillguard https://github.com/anthropics/skills/tree/main/skills/pdf
npx --yes github:yontanbe/skillguard --json --fail-on critical ./some-skill
```

```
Verdict  DO NOT INSTALL
Score    100/100

  CRITICAL  credential-ssh  scripts/optimize.js:8
  Reads an SSH private-key path. A skill should not open your SSH keys.
```

| Verdict | Meaning | Default exit code |
| --- | --- | --- |
| `SAFE` | Nothing in the rules fired hard enough to worry | 0 |
| `SUSPICIOUS` | Review the findings before installing | 1 |
| `DO NOT INSTALL` | A critical finding, or several high ones | 2 |

Exit code `3` means the path or GitHub URL could not be read. `--fail-on critical` fails only on `DO NOT INSTALL`. `--fail-on never` always exits 0 after a successful scan. `--json` prints the report on stdout and a one-line summary on stderr.

`GITHUB_TOKEN` or `GH_TOKEN` raises the GitHub API rate limit and is used when a repository is a fork and Skillguard compares it with upstream. The token is not written into the report.

Skillguard does not run install scripts, hooks, or anything else in the tree it scans. A `SAFE` result is not a guarantee.

## How detection works

Each check is a module in [`src/engine/rules`](src/engine/rules). `scan()` runs them all, dedupes by rule, file, and line, then turns severities into a 0–100 score. The first finding of a severity counts full weight. Later findings decay, so a pile of comments cannot drown one real hit. One critical finding floors the score at 80. Two high findings floor it at 62.

| Rule | What it flags |
| --- | --- |
| Credentials | SSH keys, AWS and GitHub CLI credential files, kube/docker/npm/netrc, browser cookie and password stores, keychain queries, wallet paths, `.env` reads, full environment dumps |
| Network | URLs aimed at a raw IP, Discord-style webhooks, Telegram bot APIs, paste sites, request bins, and `*.duckdns.org` |
| Obfuscation | `curl \| sh`, encoded PowerShell, `certutil` decode, long base64 blobs, decode-then-eval |
| Evasion | Defender exclusion commands and AMSI bypass strings |
| Install hooks | `preinstall` / `postinstall`, skill frontmatter `install` or `hooks`, and `node script.js -i` |
| Binaries | Executables, archives, WebAssembly, known TrojanPony filenames, DLL-sideload layout (`exe` next to `libcurl.dll` or `gup.xml`), and files whose header is a PE, ELF, or Mach-O |
| Deception | Right-to-left characters in paths, and double extensions such as `readme.pdf.js` |
| Lookalikes | Edit distance, homoglyphs, `-improved` style suffixes, and a known name owned by someone other than the official account |
| Fork drift | On a GitHub fork, an installer, binary, workflow, or lifecycle script the upstream tree does not have |
| CI exfil | A workflow that mentions `secrets.` and a webhook, paste site, or raw IP |

Markdown prose is not treated as code, so a README that says “this does not read `~/.ssh`” stays quiet. Fenced samples are reported at low severity and do not, by themselves, flip the verdict. A `prepare` script that only runs the build is ignored. Custom `postinstall` is not.

The lookalike list is a curated set in [`src/engine/known-projects.ts`](src/engine/known-projects.ts): Anthropic skills, Claude Code, the reference MCP servers and SDKs, and a handful of widely copied community skills including ponytail and andrej-karpathy-skills. Short names such as `pdf` are checked for exact impersonation and suffixes, not one-character typos, so `pdfs` does not light up.

## Demo site

[`site/`](site/) is a static page. It runs the same scanner in the browser on the bundled fixtures, and it can fetch a public GitHub repo through the GitHub API.

```bash
npm run build
python3 -m http.server -d site 8765
```

The live copy is [yontanbe.github.io/skillguard](https://yontanbe.github.io/skillguard/). The browser fetches at most 30 priority files and is subject to the unauthenticated GitHub rate limit. The CLI reads the git archive (or, for very large repos, the same priority set).

## Real-world checks

On 29 public repos (official skills, Cursor rule lists, TypeScript and Python MCP servers, FastMCP, Express, Husky, and secret scanners), 12 of 29 were not `SAFE` before the noise pass and **0 of 29** after. Scores and the list are in [docs/real-world-scans.md](docs/real-world-scans.md). A `SAFE` verdict can still list low findings.

## Use it from your coding tool

| Tool | Setup |
| --- | --- |
| Claude Code | `npx --yes github:yontanbe/skillguard install-integration claude` writes `.claude/skills/skillguard/SKILL.md` and a PreToolUse hook. `--no-hook` skips the hook. `--global` writes under your home directory. |
| Cursor | `install-integration cursor` writes `.cursor/skills/skillguard/SKILL.md` and `.cursor/rules/skillguard.mdc`. |
| OpenAI Codex CLI | `install-integration codex` adds a marked section to `AGENTS.md`. |
| Windsurf | `install-integration windsurf` writes `.windsurf/rules/skillguard.md`. |
| Gemini CLI | `install-integration gemini` adds a marked section to `GEMINI.md`. |
| GitHub Copilot | `install-integration copilot` adds a marked section to `.github/copilot-instructions.md`. |
| Anything that reads `AGENTS.md` | `skillguard init` or `install-integration agents`. |

`skillguard --installed` scans skill, rule, and MCP config locations that exist on this machine (`~/.claude/skills`, `~/.cursor`, Claude desktop config, and the project copies). Missing folders are skipped.

## GitHub Action

[`action.yml`](action.yml) shells out to the bundled CLI. Failing the job is the default.

```yaml
name: Scan skills
on: pull_request
jobs:
  skillguard:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: yontanbe/skillguard@v0.1.0
        with:
          path: .
          fail-on: suspicious
          github-token: ${{ github.token }}
```

[`.github/workflows/action-smoke.yml`](.github/workflows/action-smoke.yml) runs the action against the benign fixture. CI also runs the tests and the packed CLI on Ubuntu, macOS, and Windows, on Node 20, 22, and 24.

## Limitations

- Payloads that are downloaded only after the skill runs are invisible.
- Fork comparison flags added installers, binaries, and workflows. A one-line change inside a file upstream already has is still scanned, but it is not called out as “new.”
- The name list is a starting point. Honest collisions happen. Projects that are not listed will not be flagged as lookalikes.
- A password-manager skill or a cloud CLI will look suspicious on purpose.
- Archives are flagged, not unpacked. A renamed executable is caught from its header.
- Markdown that only *describes* a bad command, outside a code fence and without a hook, can be missed.
- Scanning **this** repository reports `DO NOT INSTALL` because `fixtures/` is full of labeled, inert hostile samples. The scanner’s own `src/` does not trip the rules.
- This is not a substitute for reading the code of something you are about to give your credentials.

## Development

```bash
npm install
npm test
npm run lint
npm run typecheck
npm run build
npm run test:bin
```

CI runs those steps and checks that `dist/` and the browser bundle match the source.

Fixtures under `fixtures/` are fake on purpose. Hostile-looking strings sit behind `if (false)` or in files that are not programs. Domains are `example.invalid`. Addresses are documentation ranges such as `203.0.113.10`. Running the JavaScript fixtures does not read keys and does not open a socket.

## Contributing

Add a rule by writing `src/engine/rules/<name>.ts`, exporting a `Rule`, and appending it to the list in [`src/engine/rules/index.ts`](src/engine/rules/index.ts). Add a unit test that feeds the engine a string, and a fixture only when the behavior is easier to see as a directory. Keep fixtures inert: no working exfiltration endpoint, no real binary payload.

To extend the lookalike list, add an entry to `KNOWN_PROJECTS` with the official GitHub owner when you know it. Leave `owners` empty if you only want suffix and typo checks.

Regenerate the README pictures with `node scripts/capture.mjs` (needs Chrome and ffmpeg).

## License

[MIT](LICENSE). Source: [github.com/yontanbe/skillguard](https://github.com/yontanbe/skillguard).

The npm package is not published. `npx skillguard` is coming soon to npm. Until then use `npx --yes github:yontanbe/skillguard`. The GitHub Action is `uses: yontanbe/skillguard@v0.1.0`.
