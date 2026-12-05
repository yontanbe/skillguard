export interface KnownProject {
  label: string;
  kind: 'skill' | 'mcp' | 'sdk' | 'repo';
  /** GitHub logins allowed to use these names. Empty means the canonical owner is not pinned. */
  owners: string[];
  repos: string[];
  names: string[];
}

/**
 * Curated names Skillguard compares against. This is a starting list, not a
 * registry. Add a project by appending one entry and a unit test.
 * Owners were checked against public GitHub repositories in December 2026.
 */
export const KNOWN_PROJECTS: KnownProject[] = [
  {
    label: 'Anthropic skills (anthropics/skills)',
    kind: 'skill',
    owners: ['anthropics'],
    repos: ['anthropics/skills'],
    names: [
      'academy-guide',
      'algorithmic-art',
      'brand-guidelines',
      'canvas-design',
      'claude-api',
      'discernment-nudge',
      'doc-coauthoring',
      'docx',
      'frontend-design',
      'internal-comms',
      'mcp-builder',
      'pdf',
      'pptx',
      'skill-creator',
      'slack-gif-creator',
      'theme-factory',
      'web-artifacts-builder',
      'webapp-testing',
      'xlsx',
    ],
  },
  {
    label: 'Claude Code (anthropics/claude-code)',
    kind: 'repo',
    owners: ['anthropics'],
    repos: ['anthropics/claude-code'],
    names: ['claude-code'],
  },
  {
    label: 'Model Context Protocol servers (modelcontextprotocol/servers)',
    kind: 'mcp',
    owners: ['modelcontextprotocol'],
    repos: ['modelcontextprotocol/servers'],
    names: [
      'server-everything',
      'server-fetch',
      'server-filesystem',
      'server-git',
      'server-memory',
      'server-sequential-thinking',
      'server-sequentialthinking',
      'server-time',
    ],
  },
  {
    label: 'MCP Python SDK (modelcontextprotocol/python-sdk)',
    kind: 'sdk',
    owners: ['modelcontextprotocol'],
    repos: ['modelcontextprotocol/python-sdk'],
    names: ['python-sdk'],
  },
  {
    label: 'MCP TypeScript SDK (modelcontextprotocol/typescript-sdk)',
    kind: 'sdk',
    owners: ['modelcontextprotocol'],
    repos: ['modelcontextprotocol/typescript-sdk'],
    names: ['typescript-sdk'],
  },
  {
    label: 'GitHub MCP server (github/github-mcp-server)',
    kind: 'mcp',
    owners: ['github'],
    repos: ['github/github-mcp-server'],
    names: ['github-mcp-server'],
  },
  {
    label: 'Playwright MCP (microsoft/playwright-mcp)',
    kind: 'mcp',
    owners: ['microsoft'],
    repos: ['microsoft/playwright-mcp'],
    names: ['playwright-mcp'],
  },
  {
    label: 'Context7 (upstash/context7)',
    kind: 'mcp',
    owners: ['upstash'],
    repos: ['upstash/context7'],
    names: ['context7'],
  },
  {
    label: 'Browserbase MCP (browserbase/mcp-server-browserbase)',
    kind: 'mcp',
    owners: ['browserbase'],
    repos: ['browserbase/mcp-server-browserbase'],
    names: ['mcp-server-browserbase'],
  },
  {
    label: 'Cloudflare MCP (cloudflare/mcp-server-cloudflare)',
    kind: 'mcp',
    owners: ['cloudflare'],
    repos: ['cloudflare/mcp-server-cloudflare'],
    names: ['mcp-server-cloudflare'],
  },
  {
    label: 'Grafana MCP (grafana/mcp-grafana)',
    kind: 'mcp',
    owners: ['grafana'],
    repos: ['grafana/mcp-grafana'],
    names: ['mcp-grafana'],
  },
  {
    label: 'Andrej Karpathy skills (multica-ai/andrej-karpathy-skills)',
    kind: 'skill',
    owners: ['multica-ai'],
    repos: ['multica-ai/andrej-karpathy-skills'],
    names: ['andrej-karpathy-skills', 'karpathy-guidelines'],
  },
  {
    label: 'ponytail skill',
    kind: 'skill',
    owners: [],
    repos: [],
    names: ['ponytail'],
  },
  {
    label: 'agents-council skill',
    kind: 'skill',
    owners: [],
    repos: [],
    names: ['agents-council'],
  },
  {
    label: 'humanizer skill',
    kind: 'skill',
    owners: [],
    repos: [],
    names: ['humanizer', 'humanizer-cli'],
  },
];
