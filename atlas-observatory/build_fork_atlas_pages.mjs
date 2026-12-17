#!/usr/bin/env node
/**
 * Fork GitHub Pages Observatory & Zero-Secret Federation Payload Builder.
 *
 * 1. Downloads pinned canonical WASM & proof modules (`store.wasm`, `codegraph.wasm`,
 *    `client-wasm-xray.mjs`, `calc-receipt.mjs`, `model-version.mjs`) from `https://github-atlas.com`.
 * 2. Analyzes the repository source tree in `codegraph.wasm` (`rulite-codegraph`) and
 *    merges `arcade-agent` v0.7.0 ECSA 2017 smell & coupling results.
 * 3. Encodes `RULATLS2` columnar tiles (`files`, `symbols`, `symbol_edges`) via `store.wasm`,
 *    verifies round-trip integrity, and mints `calc_receipt_v2` bound to `MODEL_SHA`.
 * 4. Preserves longitudinal sync & PR history via `https://<owner>.github.io/<repo>/atlas/v1/ledger.jsonl`.
 * 5. Emits `_site/` (interactive static GitHub Pages + `/atlas/v1/*` WebSeed) plus
 *    `federate_payload.json` for `POST https://github-atlas.com/_federate/publish` via GitHub OIDC.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const RUNTIME_ASSETS = [
  'model-version.mjs',
  'client-wasm-xray.mjs',
  'arcade-model.mjs',
  'calc-receipt.mjs',
  'structure.mjs',
  'graph-identity.mjs',
  'store.mjs',
  'store.wasm',
  'codegraph.wasm',
];

const DEFAULT_IGNORED_DIRS = new Set([
  '.git',
  '.github',
  '.hg',
  '.svn',
  'node_modules',
  'target',
  'dist',
  'build',
  'out',
  '.next',
  'vendor',
  'third_party',
  '3rdparty',
  'venv',
  '.venv',
  '__pycache__',
  '.pytest_cache',
  '.mypy_cache',
  '.ruff_cache',
  '.tox',
  '.gradle',
  '.idea',
  '.vscode',
  'coverage',
  '_site',
  '.atlas-wasm-cache',
  '.atlas-out',
]);

const HEADER_EXTS = new Set(['.h', '.hpp', '.hh', '.hxx']);

const LANG_EXT_MAP = {
  c: new Set(['.c', '.h']),
  cpp: new Set(['.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.hh', '.hxx']),
  python: new Set(['.py']),
  py: new Set(['.py']),
  rust: new Set(['.rs']),
  rs: new Set(['.rs']),
  ts: new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs']),
  typescript: new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs']),
  js: new Set(['.js', '.jsx', '.mjs', '.ts', '.tsx']),
  javascript: new Set(['.js', '.jsx', '.mjs', '.ts', '.tsx']),
  jvm: new Set(['.java', '.kt', '.kts']),
  java: new Set(['.java', '.kt']),
  kotlin: new Set(['.kt', '.kts', '.java']),
  kt: new Set(['.kt', '.kts', '.java']),
  go: new Set(['.go']),
  php: new Set(['.php']),
  dart: new Set(['.dart']),
  zig: new Set(['.zig']),
};

const ALL_SOURCE_EXTS = new Set([
  '.c', '.cc', '.cpp', '.cxx', '.h', '.hpp', '.hh', '.hxx',
  '.py', '.rs', '.ts', '.tsx', '.js', '.jsx', '.mjs',
  '.java', '.kt', '.kts', '.go', '.php', '.dart', '.zig',
]);

const MAX_SINGLE_FILE_BYTES = 512 * 1024;
const MAX_WASM_JSON_BYTES = 12 * 1024 * 1024; // well below 16 MiB WASM reserve ceiling
const MAX_INLINE_FEDERATE_BYTES = 3800 * 1024; // well below 4 MiB /_federate/publish ceiling
const MAX_LEDGER_HISTORY = 500;

function parseArgs(argv) {
  const out = {
    repoRoot: '.',
    sourcePath: '.',
    excludeDirs: '',
    ruliteLang: 'auto',
    languageLabel: '',
    forkRepo: '',
    upstreamRepo: '',
    commitSha: '',
    forkHeadSha: '',
    baseSha: '',
    prNumber: '',
    commitCount: '0',
    arcadeJson: '',
    prAttribution: '',
    siteDir: '_site',
    payloadOut: 'federate_payload.json',
    summaryOut: 'pr_comment.md',
    titleOut: '',
    atlasOrigin: 'https://github-atlas.com',
    cacheDir: '.atlas-wasm-cache',
  };
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i];
    if (!arg.startsWith('--')) continue;
    const key = arg.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    const val = argv[i + 1] !== undefined && !argv[i + 1].startsWith('--') ? argv[++i] : 'true';
    if (key in out) out[key] = val;
  }
  return out;
}

function sha256Hex(bytes) {
  return crypto.createHash('sha256').update(bytes).digest('hex');
}

function round4(n) {
  return Number.isFinite(n) ? Math.round(n * 10000) / 10000 : null;
}

async function ensureAtlasRuntimeAssets(atlasOrigin, cacheDir) {
  fs.mkdirSync(cacheDir, { recursive: true });
  const base = atlasOrigin.replace(/\/+$/, '');
  for (const name of RUNTIME_ASSETS) {
    const dest = path.join(cacheDir, name);
    if (fs.existsSync(dest) && fs.statSync(dest).size > 0) continue;
    const url = `${base}/${name}`;
    const res = await fetch(url, { headers: { 'User-Agent': 'atlas-fork-observatory/1.0' } });
    if (!res.ok) {
      throw new Error(`Failed to fetch canonical runtime asset ${url}: HTTP ${res.status}`);
    }
    const buf = Buffer.from(await res.arrayBuffer());
    fs.writeFileSync(dest, buf);
  }
}

function normalizePosix(relPath) {
  return relPath.split(path.sep).join('/').replace(/^\.\/+/, '');
}

function collectSourceFiles(repoRoot, sourcePath, excludeDirsStr, ruliteLang) {
  const rootAbs = path.resolve(repoRoot);
  const sub = (sourcePath || '.').trim() || '.';
  let startAbs = path.resolve(rootAbs, sub);
  if (!fs.existsSync(startAbs)) startAbs = rootAbs;

  const extraIgnored = new Set(
    String(excludeDirsStr || '')
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
  );

  const langKey = String(ruliteLang || 'auto').trim().toLowerCase();
  const allowedExts = LANG_EXT_MAP[langKey] || ALL_SOURCE_EXTS;

  const candidates = [];
  function walk(dirAbs) {
    let entries;
    try {
      entries = fs.readdirSync(dirAbs, { withFileTypes: true });
    } catch {
      return;
    }
    for (const ent of entries) {
      const name = ent.name;
      const full = path.join(dirAbs, name);
      const rel = normalizePosix(path.relative(rootAbs, full));
      if (ent.isDirectory()) {
        if (DEFAULT_IGNORED_DIRS.has(name) || extraIgnored.has(name) || extraIgnored.has(rel)) {
          continue;
        }
        walk(full);
      } else if (ent.isFile()) {
        const ext = path.extname(name).toLowerCase();
        if (!allowedExts.has(ext)) continue;
        let st;
        try {
          st = fs.statSync(full);
        } catch {
          continue;
        }
        if (st.size === 0 || st.size > MAX_SINGLE_FILE_BYTES) continue;
        candidates.push({ full, rel, ext, size: st.size });
      }
    }
  }

  walk(startAbs);
  // Fallback to all source extensions if specific language filter yielded 0 files
  if (candidates.length === 0 && allowedExts !== ALL_SOURCE_EXTS) {
    return collectSourceFiles(repoRoot, sourcePath, excludeDirsStr, 'auto');
  }

  // Sort headers first (preserves C/C++ cross-TU declarations), then lexicographically
  candidates.sort((a, b) => {
    const aHdr = HEADER_EXTS.has(a.ext) ? 0 : 1;
    const bHdr = HEADER_EXTS.has(b.ext) ? 0 : 1;
    if (aHdr !== bHdr) return aHdr - bHdr;
    return a.rel.localeCompare(b.rel, 'en');
  });

  const selected = [];
  let jsonBytesBudget = 256;
  for (const item of candidates) {
    let raw;
    try {
      raw = fs.readFileSync(item.full);
    } catch {
      continue;
    }
    // Skip binary files containing NUL bytes
    if (raw.includes(0)) continue;
    const text = raw.toString('utf8');
    const estimatedJsonBytes = Buffer.byteLength(item.rel, 'utf8') + Buffer.byteLength(text, 'utf8') + 32;
    if (jsonBytesBudget + estimatedJsonBytes > MAX_WASM_JSON_BYTES) {
      continue;
    }
    jsonBytesBudget += estimatedJsonBytes;
    selected.push([item.rel, text]);
  }
  return selected;
}

function inferPrimaryLang(sourceFiles, ruliteLang, languageLabel) {
  if (languageLabel && languageLabel.trim()) return languageLabel.trim();
  const key = String(ruliteLang || '').toLowerCase();
  const map = {
    c: 'c',
    cpp: 'cpp',
    python: 'py',
    py: 'py',
    rust: 'rs',
    rs: 'rs',
    ts: 'ts',
    typescript: 'ts',
    js: 'js',
    javascript: 'js',
    jvm: 'java',
    java: 'java',
    kotlin: 'kt',
    kt: 'kt',
    go: 'go',
    php: 'php',
    dart: 'dart',
    zig: 'zig',
  };
  if (map[key]) return map[key];
  const counts = new Map();
  for (const [p] of sourceFiles) {
    const ext = path.extname(p).toLowerCase().slice(1);
    if (ext) counts.set(ext, (counts.get(ext) || 0) + 1);
  }
  let best = 'py';
  let bestN = -1;
  for (const [ext, n] of counts.entries()) {
    if (n > bestN) {
      best = ext === 'h' ? 'c' : ext === 'hpp' || ext === 'cc' || ext === 'cxx' ? 'cpp' : ext === 'tsx' ? 'ts' : ext === 'jsx' || ext === 'mjs' ? 'js' : ext;
      bestN = n;
    }
  }
  return best;
}

function mapCodegraphLang(rawLang, ruliteLang) {
  const k = String(ruliteLang || rawLang || 'auto').toLowerCase();
  if (k === 'py' || k === 'python') return 'python';
  if (k === 'rs' || k === 'rust') return 'rust';
  if (k === 'ts' || k === 'typescript' || k === 'js' || k === 'javascript') return 'ts';
  if (k === 'jvm' || k === 'java' || k === 'kotlin' || k === 'kt') return 'jvm';
  if (k === 'c') return 'c';
  if (k === 'cpp' || k === 'c++') return 'cpp';
  if (k === 'php') return 'php';
  return 'auto';
}

async function fetchExistingLedger(forkRepo) {
  const [owner, name] = String(forkRepo || '').split('/');
  if (!owner || !name) return [];
  const url = `https://${owner.toLowerCase()}.github.io/${name}/atlas/v1/ledger.jsonl`;
  try {
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 8000);
    const res = await fetch(url, { signal: ctrl.signal, headers: { Accept: 'application/x-ndjson, text/plain, */*' } });
    clearTimeout(timer);
    if (!res.ok) return [];
    const text = await res.text();
    const entries = [];
    for (const line of text.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('<')) continue;
      try {
        const obj = JSON.parse(trimmed);
        if (obj && typeof obj.commit_sha === 'string') entries.push(obj);
      } catch {
        // ignore malformed line
      }
    }
    return entries;
  } catch {
    return [];
  }
}

function escapeHtml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildStaticSiteFiles({ siteDir, cacheDir, manifest, ledgerEntries, receiptV2, filesBytes, symbolsBytes, symbolEdgesBytes, prRecord, prAttribution }) {
  const assetsDir = path.join(siteDir, 'assets');
  const v1Dir = path.join(siteDir, 'atlas', 'v1');
  const tilesDir = path.join(v1Dir, 'tiles');
  const receiptsDir = path.join(v1Dir, 'receipts');
  fs.mkdirSync(assetsDir, { recursive: true });
  fs.mkdirSync(tilesDir, { recursive: true });
  fs.mkdirSync(receiptsDir, { recursive: true });

  fs.writeFileSync(path.join(siteDir, '.nojekyll'), '');

  // Copy browser-verifiable WASM & store runtime
  for (const asset of ['store.wasm', 'store.mjs', 'calc-receipt.mjs', 'model-version.mjs']) {
    fs.copyFileSync(path.join(cacheDir, asset), path.join(assetsDir, asset));
  }
  // Ensure `./assets/store.mjs` uses local `./store.wasm` when opened in browser
  const storeMjsText = fs
    .readFileSync(path.join(cacheDir, 'store.mjs'), 'utf8')
    .replace("fetch('/store.wasm?v=efb8dc7')", "fetch(new URL('./store.wasm', import.meta.url))")
    .replace("fetch('/codegraph.wasm')", "fetch(new URL('./codegraph.wasm', import.meta.url))");
  fs.writeFileSync(path.join(assetsDir, 'store.mjs'), storeMjsText, 'utf8');

  // Write WebSeed content-addressed RULATLS2 tiles & receipt
  fs.writeFileSync(path.join(tilesDir, `${manifest.files_sha256}.rulatls2`), filesBytes);
  if (symbolsBytes && manifest.symbols_sha256) {
    fs.writeFileSync(path.join(tilesDir, `${manifest.symbols_sha256}.rulatls2`), symbolsBytes);
  }
  if (symbolEdgesBytes && manifest.symbol_edges_sha256) {
    fs.writeFileSync(path.join(tilesDir, `${manifest.symbol_edges_sha256}.rulatls2`), symbolEdgesBytes);
  }
  fs.writeFileSync(path.join(receiptsDir, `${manifest.receipt_sha256}.json`), JSON.stringify(receiptV2, null, 2) + '\n', 'utf8');

  if (prRecord) {
    const prsDir = path.join(v1Dir, 'prs');
    fs.mkdirSync(prsDir, { recursive: true });
    fs.writeFileSync(path.join(prsDir, `${prRecord.pr_number}.json`), JSON.stringify(prRecord, null, 2) + '\n', 'utf8');
  }

  fs.writeFileSync(path.join(v1Dir, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', 'utf8');
  fs.writeFileSync(
    path.join(v1Dir, 'ledger.jsonl'),
    ledgerEntries.map((e) => JSON.stringify(e)).join('\n') + '\n',
    'utf8'
  );
  fs.writeFileSync(path.join(v1Dir, 'ledger.json'), JSON.stringify(ledgerEntries, null, 2) + '\n', 'utf8');
  if (prAttribution) {
    fs.writeFileSync(path.join(v1Dir, 'pr_attribution.json'), JSON.stringify(prAttribution, null, 2) + '\n', 'utf8');
  }

  const titleSlug = manifest.upstream_repo || manifest.fork_repo;
  const atlasUrl = `https://github-atlas.com/${encodeURIComponent(titleSlug).replace(/%2F/g, '/')}?view=xray`;

  const stylesCss = `:root {
  --bg: #0b0f17;
  --surface: #121826;
  --surface-2: #1a2234;
  --border: #26324b;
  --text: #e6edf7;
  --muted: #97a6c0;
  --accent: #38bdf8;
  --accent-strong: #0284c7;
  --ok: #22c55e;
  --warn: #f59e0b;
  --bad: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
  --sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
}
[data-theme="light"] {
  --bg: #f8fafc;
  --surface: #ffffff;
  --surface-2: #f1f5f9;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0284c7;
  --accent-strong: #0369a1;
  --ok: #15803d;
  --warn: #b45309;
  --bad: #b91c1c;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font-family: var(--sans);
  line-height: 1.5;
}
.container { max-width: 1200px; margin: 0 auto; padding: 24px 20px 64px; }
header {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: flex-start;
  gap: 16px; padding-bottom: 20px; border-bottom: 1px solid var(--border);
}
.eyebrow {
  font-size: 12px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.08em;
  color: var(--accent); margin-bottom: 4px;
}
h1 { margin: 0; font-size: 26px; letter-spacing: -0.02em; }
.submeta { margin-top: 6px; font-size: 13px; color: var(--muted); display: flex; flex-wrap: wrap; gap: 14px; }
.submeta a, a { color: var(--accent); text-decoration: none; }
a:hover { text-decoration: underline; }
.actions { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.btn {
  display: inline-flex; align-items: center; gap: 8px; padding: 9px 14px;
  border-radius: 8px; font-size: 13px; font-weight: 600; cursor: pointer;
  border: 1px solid var(--border); background: var(--surface); color: var(--text);
  text-decoration: none !important;
}
.btn-primary { background: var(--accent-strong); border-color: var(--accent); color: #ffffff; }
.proof-bar {
  margin-top: 18px; padding: 12px 16px; border-radius: 10px;
  background: var(--surface); border: 1px solid var(--border);
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 12px;
  font-size: 13px;
}
.badge {
  display: inline-flex; align-items: center; gap: 6px; padding: 3px 10px;
  border-radius: 999px; font-size: 12px; font-weight: 600; font-family: var(--mono);
  background: var(--surface-2); border: 1px solid var(--border);
}
.badge.ok { color: var(--ok); border-color: var(--ok); }
.badge.warn { color: var(--warn); border-color: var(--warn); }
.grid-kpi {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 14px; margin-top: 20px;
}
.card {
  background: var(--surface); border: 1px solid var(--border);
  border-radius: 12px; padding: 16px;
}
.kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
.kpi-val { font-size: 28px; font-weight: 700; font-family: var(--mono); margin-top: 4px; }
.kpi-sub { font-size: 12px; color: var(--muted); margin-top: 4px; font-family: var(--mono); }
.two-col {
  display: grid; grid-template-columns: 1.15fr 0.85fr; gap: 18px; margin-top: 20px;
}
@media (max-width: 860px) { .two-col { grid-template-columns: 1fr; } }
h2 { margin: 0 0 12px; font-size: 16px; display: flex; justify-content: space-between; align-items: center; }
.bar-row { margin-bottom: 10px; }
.bar-head { display: flex; justify-content: space-between; font-size: 12px; margin-bottom: 4px; }
.bar-track { height: 8px; background: var(--surface-2); border-radius: 999px; overflow: hidden; }
.bar-fill { height: 100%; background: var(--accent); border-radius: 999px; }
table { width: 100%; border-collapse: collapse; font-size: 13px; }
th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); }
th { color: var(--muted); font-weight: 600; font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; }
code { font-family: var(--mono); font-size: 12px; background: var(--surface-2); padding: 2px 6px; border-radius: 4px; }
.delta-pos { color: var(--ok); font-weight: 600; }
.delta-neg { color: var(--bad); font-weight: 600; }
.search-input {
  width: 100%; padding: 8px 12px; border-radius: 8px; border: 1px solid var(--border);
  background: var(--surface-2); color: var(--text); font-size: 13px; margin-bottom: 10px;
}
.spark-wrap { margin-bottom: 14px; background: var(--surface-2); border-radius: 8px; padding: 10px; }
footer { margin-top: 32px; padding-top: 16px; border-top: 1px solid var(--border); font-size: 12px; color: var(--muted); display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px; }
`;
  fs.writeFileSync(path.join(siteDir, 'styles.css'), stylesCss, 'utf8');

  const indexHtml = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${escapeHtml(titleSlug)} · GitHub Atlas Fork Observatory</title>
  <meta name="description" content="WASM-verified RULATLS2 architecture observatory, longitudinal sync/PR ledger, and ECSA 2017 smell analysis for ${escapeHtml(titleSlug)}.">
  <link rel="stylesheet" href="./styles.css">
</head>
<body>
  <div class="container">
    <header>
      <div>
        <div class="eyebrow">GitHub Atlas · Federated Fork Observatory</div>
        <h1>${escapeHtml(titleSlug)}</h1>
        <div class="submeta">
          <span>Fork: <a href="https://github.com/${escapeHtml(manifest.fork_repo)}" target="_blank" rel="noopener">${escapeHtml(manifest.fork_repo)}</a></span>
          ${manifest.upstream_repo ? `<span>Upstream: <a href="https://github.com/${escapeHtml(manifest.upstream_repo)}" target="_blank" rel="noopener">${escapeHtml(manifest.upstream_repo)}</a></span>` : ''}
          <span>Commit: <a href="https://github.com/${escapeHtml(manifest.upstream_repo || manifest.fork_repo)}/commit/${escapeHtml(manifest.commit_sha)}" target="_blank" rel="noopener"><code>${escapeHtml(manifest.commit_sha.slice(0, 10))}</code></a></span>
          <span>Language: <code>${escapeHtml(manifest.language)}</code></span>
        </div>
      </div>
      <div class="actions">
        <button id="theme-toggle" class="btn" type="button" aria-label="Toggle color theme">Theme</button>
        <a class="btn" href="./atlas/v1/manifest.json" target="_blank" rel="noopener">WebSeed JSON</a>
        <a class="btn btn-primary" href="${escapeHtml(atlasUrl)}" target="_blank" rel="noopener">Open Live X-Ray on github-atlas.com &rarr;</a>
      </div>
    </header>

    <section class="proof-bar" aria-live="polite">
      <div>
        <span id="wasm-proof-badge" class="badge warn">Verifying store.wasm + RULATLS2 SHA-256 in browser&hellip;</span>
      </div>
      <div>
        <code>calc_receipt_v2: ${escapeHtml(manifest.receipt_sha256.slice(0, 16))}&hellip;</code>
        &nbsp;&middot;&nbsp;
        <a href="./atlas/v1/receipts/${escapeHtml(manifest.receipt_sha256)}.json" target="_blank" rel="noopener">Inspect Receipt</a>
      </div>
    </section>

    <section class="grid-kpi" id="kpi-grid"></section>

    <section class="card" style="margin-top:20px;">
      <h2>
        <span>Longitudinal Upstream Sync &amp; PR Architecture Timeline</span>
        <a href="./atlas/v1/ledger.jsonl" target="_blank" rel="noopener" style="font-size:12px;font-weight:500;">Download ledger.jsonl</a>
      </h2>
      <div id="sparkline-box" class="spark-wrap" hidden></div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>Timestamp (UTC)</th>
              <th>Event</th>
              <th>Commit</th>
              <th>Balanced</th>
              <th>&Delta; Bal</th>
              <th>RCI</th>
              <th>Files / Edges</th>
              <th>SCC Cycles</th>
              <th>Smells</th>
              <th>Receipt</th>
            </tr>
          </thead>
          <tbody id="ledger-tbody"></tbody>
        </table>
      </div>
    </section>

    <section class="card" id="pr-attr-section" style="margin-top:20px;" hidden>
      <h2>
        <span>Upstream PR Attribution (Barrel-Filtered) &mdash; &#x1F534; Smell Regressions &amp; &#x1F7E2; Architecture Optimizers</span>
        <a href="./atlas/v1/pr_attribution.json" target="_blank" rel="noopener" style="font-size:12px;font-weight:500;">Download pr_attribution.json</a>
      </h2>
      <div class="two-col" style="margin-top:8px;">
        <div>
          <h3 style="margin:0 0 8px;font-size:13px;color:var(--bad);">&#x1F534; Top Smell / Cycle-Introducing PRs</h3>
          <div id="pr-regressions-box"></div>
        </div>
        <div>
          <h3 style="margin:0 0 8px;font-size:13px;color:var(--ok);">&#x1F7E2; Top Architecture-Optimizing PRs</h3>
          <div id="pr-wins-box"></div>
        </div>
      </div>
    </section>

    <div class="two-col">
      <section class="card">
        <h2>
          <span>Top Coupling Hubs &amp; Decoded RULATLS2 File Graph</span>
          <span id="decoded-count" style="font-size:12px;color:var(--muted);font-weight:500;"></span>
        </h2>
        <input id="file-filter" class="search-input" type="search" placeholder="Filter decoded RULATLS2 source paths or coupling hubs...">
        <div style="overflow-x:auto; max-height: 420px; overflow-y:auto;">
          <table>
            <thead>
              <tr>
                <th>Source File Path</th>
                <th>Direct Fan-In</th>
                <th>Out-Imports</th>
              </tr>
            </thead>
            <tbody id="files-tbody"></tbody>
          </table>
        </div>
      </section>

      <section class="card">
        <h2><span>Architecture Principle Alignment (rulite-codegraph WASM)</span></h2>
        <div id="principles-box"></div>
        <h2 style="margin-top:22px;"><span>ECSA 2017 Architecture Smells (arcade-agent v0.7.0)</span></h2>
        <div id="smells-box"></div>
      </section>
    </div>

    <footer>
      <span>Powered by <strong>rulite-codegraph WASM</strong> (<code>RULATLS2</code>) + <strong>arcade-agent v0.7.0</strong> &middot; Zero-Secret OIDC Federation</span>
      <span>MODEL_SHA: <code>${escapeHtml(manifest.model_sha.slice(0, 16))}&hellip;</code></span>
    </footer>
  </div>
  <script type="module" src="./app.mjs"></script>
</body>
</html>
`;
  fs.writeFileSync(path.join(siteDir, 'index.html'), indexHtml, 'utf8');

  const appMjs = `import { database, checksum } from './assets/store.mjs';
import { MODEL_SHA } from './assets/model-version.mjs';

const savedTheme = localStorage.getItem('atlas-obs-theme') ||
  (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
document.documentElement.dataset.theme = savedTheme;
document.getElementById('theme-toggle')?.addEventListener('click', () => {
  const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
  document.documentElement.dataset.theme = next;
  localStorage.setItem('atlas-obs-theme', next);
});

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtNum(v, digits = 4) {
  return typeof v === 'number' && Number.isFinite(v) ? v.toFixed(digits) : '—';
}

function fmtDelta(v, invert = false) {
  if (typeof v !== 'number' || !Number.isFinite(v) || Math.abs(v) < 1e-6) return '<span style="color:var(--muted)">0</span>';
  const sign = v > 0 ? '+' : '';
  const good = invert ? v < 0 : v > 0;
  const cls = good ? 'delta-pos' : 'delta-neg';
  const txt = Number.isInteger(v) ? \`\${sign}\${v}\` : \`\${sign}\${v.toFixed(4)}\`;
  return \`<span class="\${cls}">\${txt}</span>\`;
}

async function boot() {
  const [manifest, ledger, prAttr] = await Promise.all([
    fetch('./atlas/v1/manifest.json').then((r) => r.json()),
    fetch('./atlas/v1/ledger.json').then((r) => r.json()).catch(() => []),
    fetch('./atlas/v1/pr_attribution.json').then((r) => (r.ok ? r.json() : null)).catch(() => null),
  ]);

  const m = manifest.metrics || {};
  const kpis = [
    { label: 'Balanced Arch Score', val: fmtNum(m.balanced, 4), sub: \`arcade-agent: \${fmtNum(m.balanced_arcade, 4)}\` },
    { label: 'Coupling Index (RCI)', val: fmtNum(m.rci, 4), sub: \`TurboMQ: \${fmtNum(m.turbomq, 4)}\` },
    { label: 'Source Files & Edges', val: \`\${m.files ?? 0}\`, sub: \`\${m.edges ?? 0} edges · \${m.symbols ?? 0} symbols\` },
    { label: 'SCC File Cycles', val: \`\${m.scc_count ?? 0}\`, sub: \`\${m.cyclic_files ?? 0} cyclic files\` },
    { label: 'ECSA 2017 Smells', val: \`\${m.smells ?? 0}\`, sub: \`rulite smells: \${m.rulite_smells ?? 0}\` },
    { label: 'Receipt Risk Score', val: \`\${manifest.receipt_summary?.score ?? 0}/100\`, sub: \`Band: \${manifest.receipt_summary?.band || 'LOW'} (\${manifest.receipt_summary?.max_big_o || 'O(1)'})\` },
  ];
  document.getElementById('kpi-grid').innerHTML = kpis
    .map((k) => \`<div class="card"><div class="kpi-label">\${esc(k.label)}</div><div class="kpi-val">\${esc(k.val)}</div><div class="kpi-sub">\${esc(k.sub)}</div></div>\`)
    .join('');

  // Render Principle Signals
  const sigs = manifest.principle_signals || {};
  const sigKeys = Object.keys(sigs);
  document.getElementById('principles-box').innerHTML = sigKeys.length
    ? sigKeys.map((k) => {
        const pct = Math.max(0, Math.min(100, Math.round(Number(sigs[k] || 0) * 100)));
        return \`<div class="bar-row"><div class="bar-head"><span>\${esc(k)}</span><code>\${fmtNum(Number(sigs[k]), 3)}</code></div><div class="bar-track"><div class="bar-fill" style="width:\${pct}%"></div></div></div>\`;
      }).join('')
    : '<div style="color:var(--muted);font-size:13px;">No principle signals available.</div>';

  // Render ECSA 2017 Smells
  const byType = manifest.smells_by_type || {};
  const topSmells = manifest.top_smells || [];
  const typePills = Object.entries(byType)
    .map(([k, c]) => \`<span class="badge" style="margin:0 6px 6px 0;">\${esc(k)}: \${esc(c)}</span>\`)
    .join('');
  const smellRows = topSmells.slice(0, 8)
    .map((s) => \`<div style="padding:8px 0;border-bottom:1px solid var(--border);font-size:12px;"><strong>\${esc(s.smell_type)}</strong> \${s.component ? \`<code>\${esc(s.component)}</code>\` : ''}<div style="color:var(--muted);margin-top:2px;">\${esc(s.description)}</div></div>\`)
    .join('');
  document.getElementById('smells-box').innerHTML =
    (typePills ? \`<div style="margin-bottom:8px;">\${typePills}</div>\` : '') +
    (smellRows || '<div style="color:var(--ok);font-size:13px;">Zero ECSA 2017 architecture smells detected.</div>');

  // Render Longitudinal Ledger & SVG Sparkline
  const repoForCommit = manifest.upstream_repo || manifest.fork_repo;
  document.getElementById('ledger-tbody').innerHTML = ledger.slice(0, 50).map((row) => {
    const rm = row.metrics || {};
    const rd = row.arcade_delta || {};
    const evt = row.kind === 'pull_request' && row.pr_number
      ? \`<a href="https://github.com/\${esc(manifest.fork_repo)}/pull/\${esc(row.pr_number)}" target="_blank">PR #\${esc(row.pr_number)}</a>\`
      : '<span class="badge">sync</span>';
    return \`<tr>
      <td><code>\${esc(String(row.timestamp || '').replace('T', ' ').slice(0, 19))}</code></td>
      <td>\${evt}</td>
      <td><a href="https://github.com/\${esc(repoForCommit)}/commit/\${esc(row.commit_sha)}" target="_blank"><code>\${esc(String(row.commit_sha || '').slice(0, 8))}</code></a></td>
      <td><code>\${fmtNum(rm.balanced, 4)}</code></td>
      <td>\${fmtDelta(rd.delta_balanced, false)}</td>
      <td><code>\${fmtNum(rm.rci, 4)}</code></td>
      <td><code>\${rm.files ?? '—'} / \${rm.edges ?? '—'}</code></td>
      <td><code>\${rm.scc_count ?? 0}</code> \${rd.delta_scc ? \`(\${fmtDelta(rd.delta_scc, true)})\` : ''}</td>
      <td><code>\${rm.smells ?? 0}</code> \${rd.delta_smells ? \`(\${fmtDelta(rd.delta_smells, true)})\` : ''}</td>
      <td><a href="./atlas/v1/receipts/\${esc(row.receipt_sha256)}.json" target="_blank"><code>\${esc(String(row.receipt_sha256 || '').slice(0, 8))}</code></a></td>
    </tr>\`;
  }).join('');

  const sparkPts = ledger.length >= 2
    ? ledger.slice(0, 30).reverse().map((p) => Number(p.metrics?.balanced ?? 0))
    : Array.isArray(prAttr?.timeline) && prAttr.timeline.length >= 2
      ? prAttr.timeline.slice(-30).map((p) => Number(p.balanced ?? 0))
      : [];
  const sparkLabel = ledger.length >= 2
    ? \`BalancedArchitectureScore trend (\${sparkPts.length} snapshots)\`
    : \`BalancedArchitectureScore across recent \${sparkPts.length} upstream PRs (barrel-filtered)\`;

  if (sparkPts.length >= 2) {
    const vals = sparkPts;
    const minV = Math.max(0, Math.min(...vals) - 0.05);
    const maxV = Math.min(1, Math.max(...vals) + 0.05);
    const span = Math.max(0.01, maxV - minV);
    const w = 600, h = 56;
    const coords = vals.map((v, i) => {
      const x = (i / (vals.length - 1)) * (w - 16) + 8;
      const y = h - 8 - ((v - minV) / span) * (h - 16);
      return \`\${x.toFixed(1)},\${y.toFixed(1)}\`;
    }).join(' ');
    const box = document.getElementById('sparkline-box');
    box.hidden = false;
    box.innerHTML = \`<div style="font-size:11px;color:var(--muted);margin-bottom:4px;">\${esc(sparkLabel)}</div>
      <svg viewBox="0 0 \${w} \${h}" width="100%" height="\${h}" role="img" aria-label="Balanced score sparkline">
        <polyline fill="none" stroke="var(--accent)" stroke-width="2.2" points="\${coords}"/>
      </svg>\`;
  }

  // Render Barrel-Filtered Upstream PR Attribution (Smell Regressions & Architecture Optimizers)
  if (prAttr && (prAttr.inspected_pr_count || 0) > 0) {
    const sec = document.getElementById('pr-attr-section');
    if (sec) sec.hidden = false;
    const h2 = sec?.querySelector('h2');
    if (h2) {
      const barrelNote = prAttr.barrel_noise_suppressed > 0
        ? \` &middot; \${prAttr.barrel_noise_suppressed} barrel cycles filtered\`
        : '';
      h2.innerHTML = \`<span>Upstream PR Architecture Attribution <span style="font-size:12px;font-weight:500;color:var(--muted);">(\${prAttr.inspected_pr_count} PRs inspected\${barrelNote})</span></span><a href="./atlas/v1/pr_attribution.json" target="_blank" rel="noopener" style="font-size:12px;font-weight:500;">Download pr_attribution.json</a>\`;
    }
    const upSlug = prAttr.upstream_repo || repoForCommit;
    const renderPrList = (items, kind) => {
      if (!items || items.length === 0) {
        return '<div style="color:var(--muted);font-size:12px;">No high-signal PRs detected in inspected window.</div>';
      }
      return items.slice(0, 6).map((item) => {
        const d = item.delta || {};
        const edges = kind === 'regression' ? (item.added_cycle_edges || []) : (item.broken_cycle_edges || []);
        const edgeHint = edges.length
          ? \`<div style="font-size:11px;color:var(--muted);margin-top:3px;">\${kind === 'regression' ? 'New cycle edge' : 'Broken cycle edge'}: <code>\${esc(edges[0][0])} &rarr; \${esc(edges[0][1])}</code></div>\`
          : '';
        const xpkgNote = d.cross_pkg_edges ? \` &middot; &Delta;CrossPkg \${fmtDelta(d.cross_pkg_edges, true)}\` : '';
        return \`<div style="padding:9px 0;border-bottom:1px solid var(--border);font-size:12px;">
          <div>
            <a href="https://github.com/\${esc(upSlug)}/pull/\${esc(item.pr_number)}" target="_blank" rel="noopener"><strong>#\${esc(item.pr_number)}</strong></a>
            &nbsp;\${esc(item.title)}
          </div>
          <div style="margin-top:4px;color:var(--muted);">
            &Delta;Bal \${fmtDelta(d.balanced, false)} &middot;
            &Delta;TrueCyclic \${fmtDelta(d.true_cyclic, true)} &middot;
            &Delta;Smells \${fmtDelta(d.smells, true)}\${xpkgNote} &middot;
            <a href="https://github-atlas.com/\${esc(upSlug)}?view=xray" target="_blank" rel="noopener">X-Ray &rarr;</a>
          </div>
          \${edgeHint}
        </div>\`;
      }).join('');
    };
    document.getElementById('pr-regressions-box').innerHTML = renderPrList(prAttr.regressions, 'regression');
    document.getElementById('pr-wins-box').innerHTML = renderPrList(prAttr.wins, 'win');
  }

  // Live In-Browser store.wasm + WebCrypto SHA-256 Verification of RULATLS2 tile!
  const badge = document.getElementById('wasm-proof-badge');
  try {
    const [wasmBuf, tileBuf, receipt] = await Promise.all([
      fetch('./assets/store.wasm').then((r) => r.arrayBuffer()),
      fetch(\`./atlas/v1/tiles/\${manifest.files_sha256}.rulatls2\`).then((r) => r.arrayBuffer()),
      fetch(\`./atlas/v1/receipts/\${manifest.receipt_sha256}.json\`).then((r) => r.json()),
    ]);
    const actualTileSha = await checksum(tileBuf);
    if (actualTileSha !== manifest.files_sha256 || receipt?.provenance?.input_graph_digest?.hex !== actualTileSha) {
      throw new Error('Tile SHA-256 digest mismatch');
    }
    if (receipt?.provenance?.program_digest?.hex !== MODEL_SHA) {
      throw new Error('MODEL_SHA mismatch');
    }
    const db = database(await WebAssembly.compile(wasmBuf));
    const decodedRows = db.decode('files', new Uint8Array(tileBuf));
    badge.className = 'badge ok';
    badge.textContent = \`✓ Browser WASM Verified · RULATLS2 decoded (\${decodedRows.length} files) · SHA-256 & MODEL_SHA match\`;
    document.getElementById('decoded-count').textContent = \`\${decodedRows.length} files in RULATLS2\`;

    // Compute direct fan-in & out-degree directly from decoded RULATLS2 rows!
    const fanIn = new Int32Array(decodedRows.length);
    const outCount = new Int32Array(decodedRows.length);
    for (let i = 0; i < decodedRows.length; i++) {
      const edgeSpec = decodedRows[i][3] || '';
      if (!edgeSpec) continue;
      const parts = edgeSpec.split(',');
      outCount[i] = parts.length;
      for (const tok of parts) {
        const dst = Number(tok.split(':')[0]);
        if (Number.isInteger(dst) && dst >= 0 && dst < decodedRows.length) fanIn[dst]++;
      }
    }
    const items = decodedRows.map((r, i) => ({ path: r[0], fanIn: fanIn[i], out: outCount[i] }));
    items.sort((a, b) => b.fanIn - a.fanIn || b.out - a.out || a.path.localeCompare(b.path, 'en'));

    const tbody = document.getElementById('files-tbody');
    const renderFiles = (q = '') => {
      const needle = q.trim().toLowerCase();
      const filtered = needle ? items.filter((x) => x.path.toLowerCase().includes(needle)) : items;
      tbody.innerHTML = filtered.slice(0, 120).map((x) => \`<tr>
        <td><code>\${esc(x.path)}</code></td>
        <td><code>\${x.fanIn}</code></td>
        <td><code>\${x.out}</code></td>
      </tr>\`).join('');
    };
    renderFiles();
    document.getElementById('file-filter')?.addEventListener('input', (e) => renderFiles(e.target.value));
  } catch (err) {
    badge.className = 'badge warn';
    badge.textContent = \`Verification warning: \${err.message}\`;
  }
}

boot();
`;
  fs.writeFileSync(path.join(siteDir, 'app.mjs'), appMjs, 'utf8');
}

async function main() {
  const args = parseArgs(process.argv);
  const cacheDir = path.resolve(args.cacheDir);
  await ensureAtlasRuntimeAssets(args.atlasOrigin, cacheDir);

  const storeModUrl = pathToFileURL(path.join(cacheDir, 'store.mjs')).href;
  const xrayModUrl = pathToFileURL(path.join(cacheDir, 'client-wasm-xray.mjs')).href;
  const modelVerUrl = pathToFileURL(path.join(cacheDir, 'model-version.mjs')).href;

  const { database, codegraph } = await import(storeModUrl);
  const { buildClientXraySnapshot } = await import(xrayModUrl);
  const { MODEL_SHA } = await import(modelVerUrl);

  const storeWasm = new WebAssembly.Module(fs.readFileSync(path.join(cacheDir, 'store.wasm')));
  const cgWasm = new WebAssembly.Module(fs.readFileSync(path.join(cacheDir, 'codegraph.wasm')));
  const db = database(storeWasm);
  const cg = codegraph(cgWasm);

  const sourceFiles = collectSourceFiles(args.repoRoot, args.sourcePath, args.excludeDirs, args.ruliteLang);
  if (sourceFiles.length === 0) {
    throw new Error(`No source files discovered in ${args.repoRoot} (source-path=${args.sourcePath})`);
  }

  const rawLang = inferPrimaryLang(sourceFiles, args.ruliteLang, '');
  const cgLang = mapCodegraphLang(rawLang, args.ruliteLang);

  // 1. Analyze symbol & file dependency graph in codegraph.wasm (rulite-codegraph)
  const cgRes = cg.analyzeFiles({ lang: cgLang, files: sourceFiles });

  const pathSet = new Set(sourceFiles.map(([p]) => p));
  const paths = [...pathSet].sort((a, b) => a.localeCompare(b, 'en'));
  const pathIndex = new Map(paths.map((p, idx) => [p, idx]));

  const edges = [];
  for (const fe of cgRes.file_edges || []) {
    const u = pathIndex.get(fe[0]);
    const v = pathIndex.get(fe[1]);
    if (u !== undefined && v !== undefined && u !== v) {
      edges.push([u, v]);
    }
  }

  const forkRepo = args.forkRepo.trim();
  const upstreamRepo = args.upstreamRepo.trim();
  const targetRepo = upstreamRepo || forkRepo;
  const commitSha = args.commitSha.trim().toLowerCase();
  if (!/^[a-f0-9]{40}$/.test(commitSha)) {
    throw new Error(`Expected 40-char hex --commit-sha, got: ${args.commitSha}`);
  }
  const nowIso = new Date().toISOString();

  // 2. Build RULATLS2 `files` table + `calc_receipt_v2` pinned to MODEL_SHA
  const snap = buildClientXraySnapshot({
    entry: { repo: targetRepo, id: 0, head: commitSha, language: rawLang },
    graphDoc: {
      id: 0,
      repo: targetRepo,
      head: commitSha,
      snapshot: nowIso,
      graph: { paths, edges, lang: rawLang, cochange: false },
    },
    db,
  });

  // Encode real 6-tuple `symbols` & 4-tuple `symbol_edges` from codegraph.wasm and verify round-trip
  let encodedSymbols = null;
  let symbolsSha256 = null;
  if (Array.isArray(cgRes.symbols) && cgRes.symbols.length > 0) {
    const symRows = cgRes.symbols
      .map((r) => [String(r[0] ?? ''), String(r[1] ?? ''), String(r[2] ?? ''), String(r[3] ?? ''), String(r[4] ?? ''), String(r[5] ?? '0')])
      .sort((a, b) => a[0].localeCompare(b[0], 'en') || Number(a[5]) - Number(b[5]) || a[1].localeCompare(b[1], 'en'));
    encodedSymbols = db.encode('symbols', symRows);
    if (db.decode('symbols', encodedSymbols).length !== symRows.length) {
      throw new Error('symbols RULATLS2 round-trip count mismatch');
    }
    symbolsSha256 = sha256Hex(encodedSymbols);
  }

  let encodedSymbolEdges = null;
  let symbolEdgesSha256 = null;
  if (Array.isArray(cgRes.symbol_edges) && cgRes.symbol_edges.length > 0) {
    const edgeRows = cgRes.symbol_edges
      .map((r) => [String(r[0] ?? ''), String(r[1] ?? ''), String(r[2] ?? 'uses'), String(r[3] ?? '0')])
      .sort((a, b) => a[0].localeCompare(b[0], 'en') || a[1].localeCompare(b[1], 'en') || a[2].localeCompare(b[2], 'en'));
    encodedSymbolEdges = db.encode('symbol_edges', edgeRows);
    if (db.decode('symbol_edges', encodedSymbolEdges).length !== edgeRows.length) {
      throw new Error('symbol_edges RULATLS2 round-trip count mismatch');
    }
    symbolEdgesSha256 = sha256Hex(encodedSymbolEdges);
  }

  // 3. Merge arcade-agent v0.7.0 ECSA 2017 smells & metrics
  let arcadePy = null;
  if (args.arcadeJson && fs.existsSync(args.arcadeJson)) {
    try {
      arcadePy = JSON.parse(fs.readFileSync(args.arcadeJson, 'utf8'));
    } catch {
      arcadePy = null;
    }
  }

  let prAttribution = null;
  if (args.prAttribution && fs.existsSync(args.prAttribution)) {
    try {
      prAttribution = JSON.parse(fs.readFileSync(args.prAttribution, 'utf8'));
    } catch {
      prAttribution = null;
    }
  }

  const pkgArcade = cgRes?.arcade?.pkg || cgRes?.arcade?.acdc || null;
  const ruliteBal = pkgArcade?.metrics?.BalancedArchitectureScore;
  const ruliteRci = pkgArcade?.metrics?.RCI;
  const ruliteMq = pkgArcade?.metrics?.TurboMQNormalized;
  const arcadeBal = arcadePy?.balanced_score;

  const frame = snap.doc.frames[0];
  frame.symbols = Number(cgRes?.summary?.total_nodes ?? cgRes?.symbols?.length ?? 0);

  const metrics = {
    balanced: round4(ruliteBal ?? arcadeBal ?? 0),
    balanced_rulite: round4(ruliteBal),
    balanced_arcade: round4(arcadeBal),
    rci: round4(ruliteRci ?? arcadePy?.rci ?? 0),
    turbomq: round4(ruliteMq ?? arcadePy?.turbomq_norm ?? 0),
    files: paths.length,
    edges: frame.links,
    symbols: frame.symbols,
    scc_count: frame.cycles,
    cyclic_files: frame.cyclic,
    smells: Number(arcadePy?.smell_count ?? pkgArcade?.smell_count ?? 0),
    rulite_smells: Number(pkgArcade?.smell_count ?? 0),
  };

  // 4. Fetch existing longitudinal ledger from Fork GitHub Pages & compute delta
  const prNumber = args.prNumber && /^\d+$/.test(args.prNumber.trim()) ? Number(args.prNumber.trim()) : null;
  const baseSha = args.baseSha && /^[a-f0-9]{40}$/i.test(args.baseSha.trim()) ? args.baseSha.trim().toLowerCase() : null;
  const priorLedger = await fetchExistingLedger(forkRepo);

  let baseline = null;
  if (prNumber !== null && baseSha) {
    baseline = priorLedger.find((e) => e.commit_sha === baseSha) || priorLedger.find((e) => e.kind === 'sync');
  } else {
    baseline = priorLedger.find((e) => e.kind === 'sync' && e.commit_sha !== commitSha);
  }

  const arcadeDelta = baseline?.metrics
    ? {
        baseline_sha: baseline.commit_sha,
        delta_balanced: round4((metrics.balanced ?? 0) - (baseline.metrics.balanced ?? 0)),
        delta_rci: round4((metrics.rci ?? 0) - (baseline.metrics.rci ?? 0)),
        delta_scc: metrics.scc_count - (baseline.metrics.scc_count ?? 0),
        delta_smells: metrics.smells - (baseline.metrics.smells ?? 0),
        delta_files: metrics.files - (baseline.metrics.files ?? 0),
        delta_edges: metrics.edges - (baseline.metrics.edges ?? 0),
      }
    : null;

  const [forkOwner, forkName] = forkRepo.split('/');
  const webseedUrl = forkOwner && forkName
    ? `https://${forkOwner.toLowerCase()}.github.io/${forkName}/atlas/v1/`
    : null;

  const filesSha256 = snap.clientProof.manifest_sha256;
  const receiptV2 = snap.clientProof.calc_receipt_v2;
  const receiptSha256 = receiptV2.receipt_sha256;
  const displayLang = args.languageLabel?.trim() || snap.clientProof.language || rawLang.toUpperCase();

  const newEntry = {
    timestamp: nowIso,
    kind: prNumber !== null ? 'pull_request' : 'sync',
    pr_number: prNumber,
    commit_sha: commitSha,
    fork_head_sha: args.forkHeadSha || commitSha,
    base_sha: baseSha,
    files_sha256: filesSha256,
    symbols_sha256: symbolsSha256,
    receipt_sha256: receiptSha256,
    metrics,
    arcade_delta: arcadeDelta,
  };

  const dedupedLedger = [
    newEntry,
    ...priorLedger.filter((e) => !(e.commit_sha === commitSha && (e.pr_number || null) === prNumber)),
  ].slice(0, MAX_LEDGER_HISTORY);

  const manifest = {
    schema: 'atlas-fork-webseed/v1',
    generated_at: nowIso,
    fork_repo: forkRepo,
    upstream_repo: upstreamRepo || null,
    commit_sha: commitSha,
    language: displayLang,
    model_sha: MODEL_SHA,
    webseed_url: webseedUrl,
    files_sha256: filesSha256,
    files_bytes: snap.encodedFiles.byteLength,
    symbols_sha256: symbolsSha256,
    symbols_bytes: encodedSymbols ? encodedSymbols.byteLength : 0,
    symbol_edges_sha256: symbolEdgesSha256,
    symbol_edges_bytes: encodedSymbolEdges ? encodedSymbolEdges.byteLength : 0,
    receipt_sha256: receiptSha256,
    receipt_summary: receiptV2.summary,
    metrics,
    arcade_delta: arcadeDelta,
    principle_signals: pkgArcade?.principle_signals || {},
    smells_by_type: arcadePy?.smells_by_type || {},
    top_smells: arcadePy?.top_smells || [],
    hubs: frame.hubs || [],
    ledger_total: dedupedLedger.length,
    ...(prAttribution
      ? {
          pr_attribution_summary: {
            mode: prAttribution.mode,
            inspected_pr_count: prAttribution.inspected_pr_count || 0,
            regressions_count: prAttribution.regressions?.length || 0,
            wins_count: prAttribution.wins?.length || 0,
          },
        }
      : {}),
  };

  const prRecord = prNumber !== null
    ? {
        schema: 1,
        fork_repo: forkRepo,
        upstream_repo: upstreamRepo || null,
        pr_number: prNumber,
        base_sha: baseSha,
        head_sha: commitSha,
        files_sha256: filesSha256,
        receipt_sha256: receiptSha256,
        metrics,
        arcade_delta: arcadeDelta,
        updated_at: nowIso,
      }
    : null;

  // 5. Write Static GitHub Pages & WebSeed directory (`_site/`)
  buildStaticSiteFiles({
    siteDir: path.resolve(args.siteDir),
    cacheDir,
    manifest,
    ledgerEntries: dedupedLedger,
    receiptV2,
    filesBytes: Buffer.from(snap.encodedFiles),
    symbolsBytes: encodedSymbols ? Buffer.from(encodedSymbols) : null,
    symbolEdgesBytes: encodedSymbolEdges ? Buffer.from(encodedSymbolEdges) : null,
    prRecord,
    prAttribution,
  });

  // 6. Emit OIDC Federation Payload (`federate_payload.json`) respecting 4 MiB ceiling
  const commitCount = Number.isSafeInteger(Number(args.commitCount)) && Number(args.commitCount) >= 0
    ? Number(args.commitCount)
    : 0;

  const compactPrAttr = prAttribution
    ? {
        mode: prAttribution.mode,
        upstream_repo: prAttribution.upstream_repo || upstreamRepo || null,
        barrel_filtered: Boolean(prAttribution.barrel_filtered !== false),
        barrel_noise_suppressed: prAttribution.barrel_noise_suppressed || 0,
        inspected_pr_count: prAttribution.inspected_pr_count || 0,
        regressions: (prAttribution.regressions || []).slice(0, 6).map((x) => ({
          pr_number: x.pr_number,
          sha: x.sha,
          title: x.title,
          delta: x.delta,
          added_cycle_edges: (x.added_cycle_edges || []).slice(0, 3),
        })),
        wins: (prAttribution.wins || []).slice(0, 6).map((x) => ({
          pr_number: x.pr_number,
          sha: x.sha,
          title: x.title,
          delta: x.delta,
          broken_cycle_edges: (x.broken_cycle_edges || []).slice(0, 3),
        })),
      }
    : undefined;

  const federatePayload = {
    upstream_repo: upstreamRepo || undefined,
    commit_sha: commitSha,
    base_sha: baseSha || undefined,
    pr_number: prNumber ?? undefined,
    language: displayLang,
    commit_count: commitCount,
    webseed_url: webseedUrl || undefined,
    files_sha256: filesSha256,
    files_rulatls2_b64: Buffer.from(snap.encodedFiles).toString('base64'),
    symbol_summary: cgRes.summary || undefined,
    arcade: cgRes.arcade || undefined,
    frame,
    calc_receipt_v2: receiptV2,
    metrics,
    arcade_delta: arcadeDelta || undefined,
    pr_attribution: compactPrAttr,
  };

  if (encodedSymbols) {
    const symB64 = Buffer.from(encodedSymbols).toString('base64');
    if (Buffer.byteLength(JSON.stringify(federatePayload), 'utf8') + symB64.length < MAX_INLINE_FEDERATE_BYTES) {
      federatePayload.symbols_rulatls2_b64 = symB64;
    }
  }
  if (encodedSymbolEdges) {
    const edgeB64 = Buffer.from(encodedSymbolEdges).toString('base64');
    if (Buffer.byteLength(JSON.stringify(federatePayload), 'utf8') + edgeB64.length < MAX_INLINE_FEDERATE_BYTES) {
      federatePayload.symbol_edges_rulatls2_b64 = edgeB64;
    }
  }

  fs.writeFileSync(path.resolve(args.payloadOut), JSON.stringify(federatePayload) + '\n', 'utf8');

  // 7. Emit GitHub Step Summary / PR Comment Markdown
  const pagesRootUrl = forkOwner && forkName ? `https://${forkOwner.toLowerCase()}.github.io/${forkName}/` : '';
  const atlasLiveUrl = prNumber !== null
    ? `https://github-atlas.com/${forkRepo}?pr=${prNumber}`
    : `https://github-atlas.com/${targetRepo}?view=xray`;

  const fmtSigned = (n) => (typeof n === 'number' && Number.isFinite(n) ? `${n > 0 ? '+' : ''}${n}` : '0');
  const upRefSlug = upstreamRepo || targetRepo;
  const attrLines = [];
  if (prAttribution && (prAttribution.inspected_pr_count || 0) > 0) {
    const barrelTxt = prAttribution.barrel_noise_suppressed > 0
      ? `, ${prAttribution.barrel_noise_suppressed} barrel-induced cyclic files filtered`
      : ', barrel `__init__.py`/`index.ts`/`mod.rs` filtered';
    attrLines.push('');
    attrLines.push(`#### 🔍 Upstream PR Attribution (${prAttribution.inspected_pr_count} PRs inspected${barrelTxt})`);
    if (prAttribution.regressions?.length > 0) {
      attrLines.push('');
      attrLines.push('**🔴 High-Signal Smell / Cycle Regressions (max 2 tagged):**');
      for (const item of prAttribution.regressions.slice(0, 2)) {
        const d = item.delta || {};
        const edgeNote = item.added_cycle_edges?.length
          ? ` — new cycle edge \`${item.added_cycle_edges[0][0]} -> ${item.added_cycle_edges[0][1]}\``
          : '';
        const xpkg = d.cross_pkg_edges ? `, ΔCrossPkg \`${fmtSigned(d.cross_pkg_edges)}\`` : '';
        attrLines.push(
          `- ${upRefSlug}#${item.pr_number} (\`${item.sha.slice(0, 8)}\`) — **${item.title}** | ΔBal \`${fmtSigned(d.balanced)}\`, ΔTrueCyclic \`${fmtSigned(d.true_cyclic)}\`, ΔSmells \`${fmtSigned(d.smells)}\`${xpkg}${edgeNote}`
        );
      }
    }
    if (prAttribution.wins?.length > 0) {
      attrLines.push('');
      attrLines.push('**🟢 High-Signal Architecture Optimizers (max 2 tagged):**');
      for (const item of prAttribution.wins.slice(0, 2)) {
        const d = item.delta || {};
        const edgeNote = item.broken_cycle_edges?.length
          ? ` — broke cycle edge \`${item.broken_cycle_edges[0][0]} -> ${item.broken_cycle_edges[0][1]}\``
          : '';
        const xpkg = d.cross_pkg_edges ? `, ΔCrossPkg \`${fmtSigned(d.cross_pkg_edges)}\`` : '';
        attrLines.push(
          `- ${upRefSlug}#${item.pr_number} (\`${item.sha.slice(0, 8)}\`) — **${item.title}** | ΔBal \`${fmtSigned(d.balanced)}\`, ΔTrueCyclic \`${fmtSigned(d.true_cyclic)}\`, ΔSmells \`${fmtSigned(d.smells)}\`${xpkg}${edgeNote}`
        );
      }
    }
    if ((prAttribution.regressions?.length || 0) === 0 && (prAttribution.wins?.length || 0) === 0) {
      attrLines.push('');
      attrLines.push('✅ No new non-barrel logic cycles or ECSA package smell regressions detected across the inspected upstream PRs.');
    }
  }

  const mdLines = [
    `### 🏛️ GitHub Atlas Architecture Observatory — \`${targetRepo}\``,
    '',
    `> 🔎 **[Open Interactive Architecture X-Ray on github-atlas.com →](${atlasLiveUrl})**` +
      (pagesRootUrl ? ` · 📊 **[Longitudinal Observatory & Ledger →](${pagesRootUrl})**` : '') +
      ` · 🔐 \`calc_receipt_v2\` Verified`,
    '',
    `| Metric | Value | Delta vs Baseline |`,
    `| :--- | :--- | :--- |`,
    `| **Balanced Architecture Score** | \`${metrics.balanced}\` (\`arcade-agent\`: \`${metrics.balanced_arcade ?? 'n/a'}\`) | \`${arcadeDelta ? (arcadeDelta.delta_balanced >= 0 ? '+' : '') + arcadeDelta.delta_balanced : 'baseline'}\` |`,
    `| **Coupling Index (RCI)** | \`${metrics.rci}\` | \`${arcadeDelta ? (arcadeDelta.delta_rci >= 0 ? '+' : '') + arcadeDelta.delta_rci : 'baseline'}\` |`,
    `| **Files / Edges / Symbols** | \`${metrics.files}\` / \`${metrics.edges}\` / \`${metrics.symbols}\` | \`${arcadeDelta ? (arcadeDelta.delta_files >= 0 ? '+' : '') + arcadeDelta.delta_files + ' files' : 'baseline'}\` |`,
    `| **SCC File Cycles** | \`${metrics.scc_count}\` (\`${metrics.cyclic_files}\` cyclic files) | \`${arcadeDelta ? (arcadeDelta.delta_scc >= 0 ? '+' : '') + arcadeDelta.delta_scc : 'baseline'}\` |`,
    `| **ECSA 2017 Smells** | \`${metrics.smells}\` | \`${arcadeDelta ? (arcadeDelta.delta_smells >= 0 ? '+' : '') + arcadeDelta.delta_smells : 'baseline'}\` |`,
    `| **Cryptographic Receipt v2** | \`${receiptSha256.slice(0, 16)}…\` (\`MODEL_SHA=${MODEL_SHA.slice(0, 12)}\`) | Verified \`RULATLS2\` |`,
    ...attrLines,
    '',
    `- **Live X-Ray on GitHub Atlas:** [${atlasLiveUrl}](${atlasLiveUrl})`,
    ...(pagesRootUrl ? [`- **Fork Observatory & Longitudinal Ledger:** [${pagesRootUrl}](${pagesRootUrl})`] : []),
    '',
  ];
  fs.writeFileSync(path.resolve(args.summaryOut), mdLines.join('\n'), 'utf8');

  if (args.titleOut) {
    const shortBase = (p) => String(p || '').split('/').pop() || '';
    const regs = prAttribution?.regressions || [];
    const wins = prAttribution?.wins || [];
    const inspected = prAttribution?.inspected_pr_count || 0;
    let regPart = '';
    let winPart = '';

    if (regs.length > 0) {
      const top = regs[0];
      const d = top.delta || {};
      if ((d.true_cyclic || 0) > 0) {
        const fh = shortBase(top.added_cycle_edges?.[0]?.[0] || top.changed_source_files?.[0]);
        regPart = `🔴 +${d.true_cyclic} Logic Cycle${d.true_cyclic > 1 ? 's' : ''}${fh ? ` (${fh})` : ''}`;
      } else if ((d.smells || 0) > 0) {
        const fh = shortBase(top.changed_source_files?.[0]);
        regPart = `🔴 +${d.smells} ECSA Smell${d.smells > 1 ? 's' : ''}${fh ? ` (${fh})` : ''}`;
      } else {
        const fh = shortBase(top.changed_source_files?.[0]);
        regPart = `🔴 +${d.cross_pkg_edges || 0} Cross-Pkg Coupling${fh ? ` (${fh})` : ''}`;
      }
    }

    if (wins.length > 0) {
      const top = wins[0];
      const d = top.delta || {};
      if ((d.true_cyclic || 0) < 0) {
        const n = Math.abs(d.true_cyclic);
        winPart = `🟢 ${n} Cycle${n > 1 ? 's' : ''} Broken`;
      } else if ((d.smells || 0) < 0) {
        const n = Math.abs(d.smells);
        winPart = `🟢 -${n} ECSA Smell${n > 1 ? 's' : ''}`;
      } else {
        winPart = '🟢 Architecture Optimization';
      }
    }

    let smartTitle = '';
    if (regPart && winPart) {
      smartTitle = `🏛️ Architecture X-Ray: ${regPart} · ${winPart} [github-atlas.com]`;
    } else if (regPart) {
      smartTitle = `🏛️ Architecture X-Ray: ${regPart} · Barrel-Filtered [github-atlas.com]`;
    } else if (winPart) {
      smartTitle = `🏛️ Architecture X-Ray: ${winPart} · Barrel-Filtered [github-atlas.com]`;
    } else {
      smartTitle = `🏛️ Architecture X-Ray: ✅ Clean Sync (${inspected} PRs · 0 New Cycles) [github-atlas.com]`;
    }
    fs.writeFileSync(path.resolve(args.titleOut), smartTitle.slice(0, 140) + '\n', 'utf8');
  }

  console.log(
    `Built Fork Observatory for ${targetRepo}@${commitSha.slice(0, 10)}: ` +
      `files=${metrics.files} edges=${metrics.edges} symbols=${metrics.symbols} ` +
      `balanced=${metrics.balanced} smells=${metrics.smells} receipt=${receiptSha256.slice(0, 12)}`
  );
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
