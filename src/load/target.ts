import type { ScanInput } from '../types.js';
import { loadGitHub, type LoadOptions } from './github.js';
import { parseGitHubUrl } from './github-url.js';
import { loadLocal } from './local.js';

export async function loadTarget(target: string, options: LoadOptions = {}): Promise<ScanInput> {
  const remote = parseGitHubUrl(target);
  if (remote) return loadGitHub(remote, options);
  return loadLocal(target);
}
