export interface GitHubTarget {
  owner: string;
  repo: string;
  ref?: string;
  subpath?: string;
}

const HOSTS = new Set(['github.com', 'www.github.com']);

export function parseGitHubUrl(input: string): GitHubTarget | null {
  const trimmed = input.trim();
  if (!trimmed || trimmed.startsWith('-')) return null;
  let url: URL;
  try {
    url = new URL(trimmed.includes('://') ? trimmed : `https://${trimmed}`);
  } catch {
    return null;
  }
  if (!HOSTS.has(url.hostname.toLowerCase())) return null;
  const parts = url.pathname.split('/').filter(Boolean);
  const owner = parts[0];
  const repo = parts[1]?.replace(/\.git$/, '');
  if (!owner || !repo) return null;
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;

  let ref: string | undefined;
  let subpath: string | undefined;
  if ((parts[2] === 'tree' || parts[2] === 'blob') && parts[3]) {
    ref = decodeURIComponent(parts[3]);
    const rest = parts
      .slice(4)
      .map((part) => decodeURIComponent(part))
      .join('/');
    if (rest) subpath = rest;
  }
  return ref || subpath ? { owner, repo, ref, subpath } : { owner, repo };
}
