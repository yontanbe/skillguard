const examples = window.SKILLGUARD_EXAMPLES || [];
const select = document.querySelector('#example');
const form = document.querySelector('#controls');
const urlInput = document.querySelector('#url');
const hint = document.querySelector('#hint');

for (const example of examples) {
  const option = document.createElement('option');
  option.value = example.id;
  option.textContent = example.title;
  if (example.hero) option.selected = true;
  select.append(option);
}

select.addEventListener('change', () => {
  const example = examples.find((item) => item.id === select.value);
  if (example) showExample(example);
});

form.addEventListener('submit', (event) => {
  event.preventDefault();
  const value = urlInput.value.trim();
  if (!value) {
    const example = examples.find((item) => item.id === select.value) || examples[0];
    if (example) showExample(example);
    return;
  }
  scanUrl(value);
});

const first = examples.find((item) => item.hero) || examples[0];
if (first) showExample(first);
else setVerdict('SUSPICIOUS', 'Scanner data is missing. Run npm run build.', 0, [], ['site/examples.js was not generated.']);

function showExample(example) {
  hint.textContent = example.blurb;
  const readme = example.files.find((file) => /(^|\/)README\.md$/i.test(file.path));
  const result = window.Skillguard.scanVirtual({
    files: example.files,
    target: example.id,
    meta: { name: example.id, forkResolution: 'not-github' },
  });
  paint(readme ? readme.text : fallbackDoc(example.title, example.files), readme ? readme.path : 'files', result);
}

async function scanUrl(raw) {
  const target = parseGitHub(raw);
  if (!target) {
    setVerdict('SUSPICIOUS', 'That does not look like a github.com repository URL.', 0, [], []);
    return;
  }
  hint.textContent = 'Fetching the file list from GitHub…';
  setVerdict('SUSPICIOUS', 'Scanning…', 0, [], ['The page is talking to api.github.com. Nothing in the repository is executed.']);
  try {
    const repo = await getJson(`https://api.github.com/repos/${target.owner}/${target.repo}`);
    const ref = target.ref || repo.default_branch;
    const tree = await getJson(
      `https://api.github.com/repos/${target.owner}/${target.repo}/git/trees/${encodeURIComponent(ref)}?recursive=1`,
    );
    let blobs = (tree.tree || []).filter((item) => item.type === 'blob' && item.path && safePath(item.path));
    if (target.subpath) {
      const prefix = target.subpath.replace(/\/$/, '');
      blobs = blobs.filter((item) => item.path === prefix || item.path.startsWith(prefix + '/'));
    }
    blobs = blobs.filter((item) => !item.path.split('/').includes('node_modules') && !item.path.split('/').includes('.git'));
    blobs.sort((a, b) => priority(a.path) - priority(b.path) || a.path.localeCompare(b.path));
    const chosen = blobs.slice(0, 30);
    const files = [];
    const notes = [];
    if (tree.truncated) notes.push('GitHub truncated the file list.');
    if (blobs.length > chosen.length) {
      notes.push(`The browser fetched ${chosen.length} of ${blobs.length} files. The CLI reads the archive.`);
    }
    await mapPool(chosen, 6, async (item) => {
      if (dangerous(item.path) || (item.size || 0) > 350000) {
        files.push({ path: item.path, text: null, binary: dangerous(item.path), headerHex: '', size: item.size || 0 });
        return;
      }
      const rawUrl = `https://raw.githubusercontent.com/${target.owner}/${target.repo}/${encodePath(ref)}/${encodePath(item.path)}`;
      const response = await fetch(rawUrl);
      if (!response.ok) return;
      const text = await response.text();
      files.push({ path: item.path, text, binary: false, headerHex: '', size: text.length });
    });
    const meta = {
      owner: repo.owner && repo.owner.login,
      name: repo.name,
      slug: repo.full_name,
      description: repo.description || '',
      isFork: Boolean(repo.fork),
      forkResolution: repo.fork ? 'parent-unavailable' : 'not-a-fork',
      parentSlug: repo.parent && repo.parent.full_name,
    };
    if (repo.fork && repo.parent && repo.parent.full_name && repo.parent.default_branch) {
      try {
        const parent = await getJson(
          `https://api.github.com/repos/${repo.parent.full_name}/git/trees/${encodeURIComponent(repo.parent.default_branch)}?recursive=1`,
        );
        if (parent.tree && !parent.truncated) {
          meta.parentPaths = parent.tree.map((item) => item.path).filter(Boolean);
          meta.forkResolution = 'compared';
          meta.parentNpmScripts = {};
        }
      } catch {
        notes.push('Fork upstream could not be listed. The other rules still ran.');
      }
    }
    const label = `https://github.com/${target.owner}/${target.repo}`;
    const result = window.Skillguard.scanVirtual({ files, target: label, meta, notes });
    const readme = files.find((file) => /(^|\/)README\.md$/i.test(file.path));
    const doc = readme ? readme.text : `# ${repo.full_name}\n\n${repo.description || 'No README in the files fetched for this scan.'}\n`;
    hint.textContent = `${repo.full_name} · ${files.length} files fetched in the browser`;
    paint(doc, readme ? readme.path : repo.full_name, result, files.map((file) => file.path));
  } catch (error) {
    hint.textContent = 'The GitHub request failed.';
    setVerdict('SUSPICIOUS', error instanceof Error ? error.message : String(error), 0, [], [
      'Unauthenticated GitHub API calls are limited. The CLI can use GITHUB_TOKEN.',
    ]);
  }
}

function paint(markdown, label, result, fileNames) {
  const doc = document.querySelector('#doc');
  const list = fileNames
    ? `<h2>Files in this scan</h2><ul class="file-list">${fileNames.slice(0, 24).map((name) => `<li>${esc(name)}</li>`).join('')}</ul>`
    : '';
  doc.innerHTML = `<p class="doc-kicker">${esc(label)}</p>${renderMarkdown(markdown || '')}${list}`;
  const verdict = document.querySelector('#verdict');
  verdict.dataset.verdict = result.verdict;
  const bar = '█'.repeat(Math.round(result.score / 10)) + '░'.repeat(10 - Math.round(result.score / 10));
  const findings = result.findings.slice(0, 8).map((finding) => `
    <li>
      <div class="finding-top"><span class="sev">${esc(finding.severity.toUpperCase())} · ${esc(finding.ruleId)}</span><span class="where">${esc(finding.file)}:${finding.line}</span></div>
      <p class="finding-msg">${esc(finding.message)}</p>
      ${finding.excerpt ? `<pre class="excerpt">${esc(finding.excerpt)}</pre>` : ''}
    </li>`).join('');
  const notes = (result.notes || []).map((note) => `<p class="note">${esc(note)}</p>`).join('');
  verdict.innerHTML = `
    <p class="verdict-kicker">Skillguard verdict</p>
    <h2 class="verdict-word">${esc(titleCase(result.verdict))}</h2>
    <div class="score-row"><div class="score-num">${result.score}<span> / 100</span></div><div class="bar">${bar}</div></div>
    ${result.findings.length ? `<ol class="findings">${findings}</ol>` : '<p class="empty">No findings in the files that were read.</p>'}
    ${notes}
    <p class="note">Nothing in the repository was executed.</p>`;
}

function setVerdict(verdict, message, score, findings, notes) {
  paint('', 'Skillguard', {
    verdict,
    score,
    findings: findings.length ? findings : [{ severity: 'info', ruleId: 'scan', file: '—', line: 1, message, excerpt: '' }],
    notes,
  });
}

function renderMarkdown(markdown) {
  const lines = String(markdown).replace(/\r\n/g, '\n').split('\n');
  let html = '';
  let list = false;
  let code = false;
  const codeBuf = [];
  const flushList = () => {
    if (!list) return;
    html += '</ul>';
    list = false;
  };
  for (const line of lines) {
    if (line.startsWith('```')) {
      flushList();
      if (code) {
        html += `<pre><code>${esc(codeBuf.join('\n'))}</code></pre>`;
        codeBuf.length = 0;
        code = false;
      } else code = true;
      continue;
    }
    if (code) {
      codeBuf.push(line);
      continue;
    }
    if (/^\s*[-*]\s+/.test(line)) {
      if (!list) {
        html += '<ul>';
        list = true;
      }
      html += `<li>${inline(line.replace(/^\s*[-*]\s+/, ''))}</li>`;
      continue;
    }
    flushList();
    if (line.startsWith('### ')) html += `<h3>${inline(line.slice(4))}</h3>`;
    else if (line.startsWith('## ')) html += `<h2>${inline(line.slice(3))}</h2>`;
    else if (line.startsWith('# ')) html += `<h1>${inline(line.slice(2))}</h1>`;
    else if (line.trim()) html += `<p>${inline(line)}</p>`;
  }
  if (code) html += `<pre><code>${esc(codeBuf.join('\n'))}</code></pre>`;
  flushList();
  return html;
}

function inline(text) {
  return esc(text).replace(/`([^`]+)`/g, '<code>$1</code>');
}

function esc(value) {
  return String(value).replace(/[&<>"']/g, (char) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  }[char]));
}

function titleCase(verdict) {
  if (verdict === 'DO NOT INSTALL') return 'Do not install';
  if (verdict === 'SUSPICIOUS') return 'Suspicious';
  return 'Safe';
}

function fallbackDoc(title, files) {
  return `# ${title}\n\n${files.map((file) => '- `' + file.path + '`').join('\n')}\n`;
}

function parseGitHub(input) {
  let url;
  try {
    url = new URL(input.includes('://') ? input : `https://${input}`);
  } catch {
    return null;
  }
  if (!/^(www\.)?github\.com$/.test(url.hostname)) return null;
  const parts = url.pathname.split('/').filter(Boolean);
  if (parts.length < 2) return null;
  const owner = parts[0];
  const repo = parts[1].replace(/\.git$/, '');
  if (!/^[\w.-]+$/.test(owner) || !/^[\w.-]+$/.test(repo)) return null;
  const parsed = { owner, repo };
  if ((parts[2] === 'tree' || parts[2] === 'blob') && parts[3]) {
    parsed.ref = decodeURIComponent(parts[3]);
    const rest = parts.slice(4).map((part) => decodeURIComponent(part)).join('/');
    if (rest) parsed.subpath = rest;
  }
  return parsed;
}

async function getJson(url) {
  const response = await fetch(url, {
    headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'skillguard' },
  });
  if (response.status === 403 || response.status === 429) {
    throw new Error('GitHub rate limit reached. Wait a minute, or use the CLI with GITHUB_TOKEN.');
  }
  if (!response.ok) throw new Error(`GitHub returned ${response.status} for ${url}.`);
  return response.json();
}

function encodePath(value) {
  return value.split('/').map((part) => encodeURIComponent(part)).join('/');
}

function safePath(value) {
  return Boolean(value) && !value.startsWith('/') && !value.split('/').includes('..');
}

function dangerous(filePath) {
  return /\.(exe|dll|scr|ps1|bat|cmd|so|dylib|zip|7z)$/i.test(filePath);
}

function priority(filePath) {
  const base = filePath.split('/').pop() || '';
  if (/^(SKILL\.md|package\.json|server\.json|hooks\.json)$/i.test(base)) return 0;
  if (/\.(ps1|bat|cmd|exe|dll|scr)$/i.test(base)) return 1;
  if (/\.(sh|bash)$/i.test(base) || filePath.includes('.github/workflows')) return 2;
  if (/\.(js|mjs|cjs|ts|py)$/i.test(base)) return 3;
  if (/\.(json|ya?ml)$/i.test(base)) return 4;
  if (/\.md$/i.test(base)) return 5;
  return 6;
}

async function mapPool(items, limit, fn) {
  let cursor = 0;
  async function worker() {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      await fn(items[index]);
    }
  }
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, () => worker()));
}
