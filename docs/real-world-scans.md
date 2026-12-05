# Real-world scans

Twenty-nine public repositories were scanned with Skillguard before and after the noise pass. They are official Claude skills, Cursor rule collections, TypeScript and Python MCP servers, a hook-heavy agent framework, libraries with ordinary network code, and security tools whose source contains the strings they detect.

A false positive here means the verdict was not `SAFE`. Low findings can remain on a `SAFE` result. They do not fail the default exit code.

| Repository | Before | After |
| --- | --- | --- |
| anthropics/skills `skill-creator` | SAFE 0 | SAFE 0 |
| anthropics/skills `pdf` | SAFE 0 | SAFE 0 |
| anthropics/skills `frontend-design` | SAFE 0 | SAFE 0 |
| anthropics/skills `mcp-builder` | SAFE 0 | SAFE 0 |
| anthropics/skills `docx` | SAFE 0 | SAFE 0 |
| anthropics/skills `webapp-testing` | SAFE 0 | SAFE 0 |
| anthropics/skills `xlsx` | SAFE 0 | SAFE 0 |
| multica-ai/andrej-karpathy-skills | SAFE 0 | SAFE 0 |
| modelcontextprotocol/servers `filesystem` | SAFE 0 | SAFE 0 |
| modelcontextprotocol/servers `memory` | SAFE 0 | SAFE 0 |
| modelcontextprotocol/servers `everything` | SUSPICIOUS 52 | SAFE 12 |
| modelcontextprotocol/servers `sequentialthinking` | SUSPICIOUS 40 | SAFE 0 |
| github/github-mcp-server | SAFE 0 | SAFE 0 |
| microsoft/playwright-mcp | SAFE 0 | SAFE 0 |
| upstash/context7 | SUSPICIOUS 29 | SAFE 15 |
| modelcontextprotocol/python-sdk | SUSPICIOUS 22 | SAFE 8 |
| modelcontextprotocol/typescript-sdk | DO NOT INSTALL 67 | SAFE 18 |
| grafana/mcp-grafana | SUSPICIOUS 44 | SAFE 15 |
| browserbase/mcp-server-browserbase | SAFE 12 | SAFE 12 |
| jlowin/fastmcp | DO NOT INSTALL 100 | SAFE 16 |
| cloudflare/mcp-server-cloudflare | DO NOT INSTALL 100 | SAFE 0 |
| mark3labs/mcp-go | SUSPICIOUS 48 | SAFE 18 |
| PatrickJS/awesome-cursorrules | DO NOT INSTALL 100 | SAFE 18 |
| sanjeed5/awesome-cursor-rules-mdc | SAFE 18 | SAFE 18 |
| expressjs/express | SAFE 0 | SAFE 0 |
| typicode/husky | SAFE 0 | SAFE 0 |
| gitleaks/gitleaks | SUSPICIOUS 49 | SAFE 18 |
| awslabs/git-secrets | SAFE 18 | SAFE 18 |
| Yelp/detect-secrets | DO NOT INSTALL 62 | SAFE 12 |

**Before:** 12 of 29 were not SAFE (41%). **After:** 0 of 29 (0%).

What changed:

- A base64 image or documentation blob is a low finding, not a suspicious one, unless something decodes it and evals it.
- Unit tests, `testdata`, and `e2e` paths are capped at low.
- `curl | sh` inside a GitHub Actions workflow is low. The same line in a skill script stays critical.
- Generated `*.d.ts` files are not treated as obfuscated programs.
- Secret-scanner rule files that contain `regexp.MustCompile` or a detector base class do not fail the scan for their own webhook examples.
- `dotenv.config` of a project `.env`, `node-gyp-build`, and `husky` install scripts no longer raise the verdict on their own.
- The official sequential-thinking package is not compared with a hyphen-stripped alias of itself.
