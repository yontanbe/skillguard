---
name: skillguard
description: Scan a third-party agent skill, Cursor rule pack, hook, or MCP server for trojanized code, lookalike names, and secret-stealing behavior before installing it. Use when the user wants to install, add, clone, or trust a skill, plugin, hook, or MCP server from GitHub or a local folder.
---

# Skillguard

Run Skillguard before installing any third-party skill, rule pack, hook, or MCP server. Do not install a package that scores DO NOT INSTALL. Skillguard only reads files. It does not execute the package.

## Command

```bash
npx --yes github:yontanbe/skillguard --json <github-url-or-path>
```

`npx skillguard` from the npm registry is coming soon and is not the install path yet.

In GitHub Actions, pin `uses: yontanbe/skillguard@v0.1.0`.

## Steps

1. Take the GitHub URL or local path. Do not run its install scripts, hooks, or postinstall.
2. Run the command above.
3. Quote each finding's file, line, and reason.
4. `DO NOT INSTALL`: stop.
5. `SUSPICIOUS`: wait for an explicit yes. Silence is not approval.
6. `SAFE`: say that a passing scan is not a guarantee, then install only if the user still wants to.
