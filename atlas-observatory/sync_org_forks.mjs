#!/usr/bin/env node
/**
 * Org-Level Scheduled Fork Sync & Atlas Observatory Orchestrator.
 *
 * Discovers all public, non-archived forks in the target organization that have
 * `.github/workflows/atlas-observatory.yml`, checks whether each fork is behind
 * its upstream default branch, and for only the repos that actually changed:
 *   1. Calls GitHub's `merge-upstream` API (zero git clone overhead).
 *   2. Disables any newly introduced upstream workflows so only
 *      `atlas-observatory.yml` remains active on the fork.
 *   3. Verifies whether `push` triggered `atlas-observatory.yml` for the new
 *      HEAD SHA; if not, triggers `workflow_dispatch` as a fallback (avoiding
 *      duplicate/cancelled concurrency races).
 *   4. Waits a random jitter interval between synced repos to stay well under
 *      GitHub Free plan's 20-concurrent-job cap and smooth traffic to
 *      https://github-atlas.com/_federate/publish.
 */

import fs from 'node:fs';

const API_BASE = 'https://api.github.com';
const API_VERSION = '2022-11-28';

function parseArgs(argv) {
  const opts = {
    org: process.env.SYNC_ORG || 'arcade-red-team',
    onlyRepo: process.env.SYNC_ONLY_REPO || '',
    workflowFile: '.github/workflows/atlas-observatory.yml',
    minDelay: Number.parseInt(process.env.SYNC_MIN_DELAY || '120', 10),
    maxDelay: Number.parseInt(process.env.SYNC_MAX_DELAY || '300', 10),
    dryRun: String(process.env.SYNC_DRY_RUN || 'false').toLowerCase() === 'true',
    forceDispatch: String(process.env.SYNC_FORCE_DISPATCH || 'false').toLowerCase() === 'true',
    summaryOut: process.env.GITHUB_STEP_SUMMARY || '',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--org' && argv[i + 1]) opts.org = argv[++i];
    else if (arg === '--only-repo' && argv[i + 1]) opts.onlyRepo = argv[++i];
    else if (arg === '--workflow-file' && argv[i + 1]) opts.workflowFile = argv[++i];
    else if (arg === '--min-delay' && argv[i + 1]) opts.minDelay = Number.parseInt(argv[++i], 10);
    else if (arg === '--max-delay' && argv[i + 1]) opts.maxDelay = Number.parseInt(argv[++i], 10);
    else if (arg === '--dry-run') opts.dryRun = true;
    else if (arg === '--force-dispatch') opts.forceDispatch = true;
    else if (arg === '--summary-out' && argv[i + 1]) opts.summaryOut = argv[++i];
  }

  if (!Number.isFinite(opts.minDelay) || opts.minDelay < 0) opts.minDelay = 0;
  if (!Number.isFinite(opts.maxDelay) || opts.maxDelay < opts.minDelay) opts.maxDelay = opts.minDelay;
  return opts;
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function shuffleInPlace(arr) {
  for (let i = arr.length - 1; i > 0; i -= 1) {
    const j = Math.floor(Math.random() * (i + 1));
    [arr[i], arr[j]] = [arr[j], arr[i]];
  }
  return arr;
}

function randomInt(min, max) {
  if (max <= min) return min;
  return min + Math.floor(Math.random() * (max - min + 1));
}

async function ghRequest(token, method, endpoint, body = undefined) {
  const url = endpoint.startsWith('http') ? endpoint : `${API_BASE}${endpoint}`;
  const headers = {
    Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': API_VERSION,
    'User-Agent': 'arcade-red-team-org-fork-sync',
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }

  const res = await fetch(url, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });

  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = { raw: text };
    }
  }
  return { ok: res.ok, status: res.status, json, headers: res.headers };
}

async function listOrgForks(token, org) {
  const repos = [];
  for (let page = 1; page <= 20; page += 1) {
    const res = await ghRequest(
      token,
      'GET',
      `/orgs/${encodeURIComponent(org)}/repos?type=forks&per_page=100&page=${page}`,
    );
    if (!res.ok) {
      throw new Error(`Failed to list forks for org ${org}: HTTP ${res.status} ${res.json?.message || ''}`);
    }
    const batch = Array.isArray(res.json) ? res.json : [];
    for (const r of batch) {
      if (r.fork && !r.archived && !r.disabled) {
        repos.push(r);
      }
    }
    if (batch.length < 100) break;
  }
  return repos;
}

async function listWorkflows(token, org, repoName) {
  const workflows = [];
  for (let page = 1; page <= 5; page += 1) {
    const res = await ghRequest(
      token,
      'GET',
      `/repos/${encodeURIComponent(org)}/${encodeURIComponent(repoName)}/actions/workflows?per_page=100&page=${page}`,
    );
    if (!res.ok) return { ok: false, status: res.status, workflows: [], message: res.json?.message };
    const batch = Array.isArray(res.json?.workflows) ? res.json.workflows : [];
    workflows.push(...batch);
    if (batch.length < 100) break;
  }
  return { ok: true, status: 200, workflows };
}

async function disableExtraActiveWorkflows(token, org, repoName, keepPath) {
  const wfRes = await listWorkflows(token, org, repoName);
  if (!wfRes.ok) return 0;
  let disabledCount = 0;
  for (const wf of wfRes.workflows) {
    if (wf.state === 'active' && wf.path !== keepPath) {
      const dis = await ghRequest(
        token,
        'PUT',
        `/repos/${encodeURIComponent(org)}/${encodeURIComponent(repoName)}/actions/workflows/${wf.id}/disable`,
      );
      if (dis.ok) {
        disabledCount += 1;
        console.log(`  [guard] Disabled newly active upstream workflow in ${repoName}: ${wf.path}`);
      } else {
        console.warn(`  [warn] Could not disable ${wf.path} in ${repoName}: HTTP ${dis.status}`);
      }
    }
  }
  return disabledCount;
}

async function getBranchHeadSha(token, org, repoName, branch) {
  const res = await ghRequest(
    token,
    'GET',
    `/repos/${encodeURIComponent(org)}/${encodeURIComponent(repoName)}/git/ref/heads/${encodeURIComponent(branch)}`,
  );
  if (!res.ok) return null;
  return res.json?.object?.sha || null;
}

async function ensureObservatoryTriggered(token, org, repoName, branch, atlasWfId, expectedSha, syncStartedMs) {
  // Wait briefly so GitHub has time to enqueue any `push`-triggered run from merge-upstream.
  await sleep(10_000);

  const runsRes = await ghRequest(
    token,
    'GET',
    `/repos/${encodeURIComponent(org)}/${encodeURIComponent(repoName)}/actions/workflows/${atlasWfId}/runs?branch=${encodeURIComponent(branch)}&per_page=5`,
  );

  if (runsRes.ok && Array.isArray(runsRes.json?.workflow_runs)) {
    const recentMatching = runsRes.json.workflow_runs.find((run) => {
      const createdMs = Date.parse(run.created_at || '');
      const shaMatches = expectedSha ? run.head_sha === expectedSha : true;
      return shaMatches && Number.isFinite(createdMs) && createdMs >= syncStartedMs - 15_000;
    });
    if (recentMatching) {
      return { triggeredBy: `${recentMatching.event} (#${recentMatching.id})`, ok: true };
    }
  }

  // Fallback: explicitly dispatch the observatory workflow on the default branch.
  const disp = await ghRequest(
    token,
    'POST',
    `/repos/${encodeURIComponent(org)}/${encodeURIComponent(repoName)}/actions/workflows/${atlasWfId}/dispatches`,
    { ref: branch },
  );
  if (disp.ok) {
    return { triggeredBy: 'workflow_dispatch', ok: true };
  }
  return {
    triggeredBy: `dispatch failed (HTTP ${disp.status}: ${disp.json?.message || 'unknown'})`,
    ok: false,
  };
}

function buildSummaryMarkdown(opts, results, startedAtIso) {
  const counts = {
    synced: 0,
    dispatched: 0,
    upToDate: 0,
    dryRun: 0,
    skipped: 0,
    conflict: 0,
    error: 0,
  };
  for (const r of results) {
    if (r.category in counts) counts[r.category] += 1;
  }

  const totalsParts = [
    `${counts.synced} synced`,
    `${counts.dispatched} force-dispatched`,
    `${counts.upToDate} up-to-date`,
  ];
  if (counts.dryRun > 0) totalsParts.push(`${counts.dryRun} dry-run`);
  totalsParts.push(`${counts.conflict} conflicts`, `${counts.error} errors`, `${counts.skipped} skipped`);

  const lines = [
    `## Org Fork Sync & Atlas Observatory (${opts.org})`,
    '',
    `- **Started:** \`${startedAtIso}\``,
    `- **Mode:** ${opts.dryRun ? '`dry-run`' : opts.forceDispatch ? '`sync + force-dispatch`' : '`sync-if-behind`'} · **Random Jitter:** \`${opts.minDelay}s–${opts.maxDelay}s\``,
    `- **Totals:** ${totalsParts.join(' · ')}`,
    '',
    '| Repo | Upstream | Behind | Status | Trigger | Disabled Upstream WFs | Delay |',
    '|------|----------|-------:|--------|---------|----------------------:|------:|',
  ];

  for (const r of results) {
    const behindStr = r.behind === null || r.behind === undefined ? '-' : String(r.behind);
    const delayStr = r.delaySec ? `${r.delaySec}s` : '-';
    const disStr = r.disabledExtra ? String(r.disabledExtra) : '0';
    lines.push(
      `| \`${r.repo}\` | \`${r.upstream || '-'}\` | ${behindStr} | ${r.statusText} | ${r.trigger || '-'} | ${disStr} | ${delayStr} |`,
    );
  }
  lines.push('');
  return lines.join('\n');
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  const token = process.env.ORG_FORK_SYNC_TOKEN || process.env.GITHUB_TOKEN || process.env.GH_TOKEN || '';
  if (!token) {
    console.error(
      'ERROR: Missing ORG_FORK_SYNC_TOKEN / GITHUB_TOKEN. Create a fine-grained PAT (or classic PAT with public_repo + workflow) and save it as org secret ORG_FORK_SYNC_TOKEN.',
    );
    process.exit(1);
  }

  const startedAtIso = new Date().toISOString();
  console.log(
    `[sync] Org=${opts.org} dryRun=${opts.dryRun} forceDispatch=${opts.forceDispatch} jitter=${opts.minDelay}-${opts.maxDelay}s`,
  );

  const onlySet = new Set(
    opts.onlyRepo
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean),
  );

  let forks = await listOrgForks(token, opts.org);
  if (onlySet.size > 0) {
    forks = forks.filter((r) => onlySet.has(r.name));
  }
  console.log(`[sync] Found ${forks.length} active fork repo(s) to inspect.`);

  const results = [];
  const actionable = [];

  // Phase 1: Lightweight inspection (no sleep) to identify repos behind upstream.
  for (const forkSummary of forks) {
    const repoName = forkSummary.name;
    const wfRes = await listWorkflows(token, opts.org, repoName);
    if (!wfRes.ok) {
      results.push({
        repo: repoName,
        upstream: '',
        behind: null,
        category: 'error',
        statusText: `error listing workflows (HTTP ${wfRes.status})`,
        trigger: '-',
        disabledExtra: 0,
        delaySec: 0,
      });
      continue;
    }

    const atlasWf = wfRes.workflows.find((w) => w.path === opts.workflowFile);
    if (!atlasWf) {
      results.push({
        repo: repoName,
        upstream: '',
        behind: null,
        category: 'skipped',
        statusText: 'skipped (no atlas-observatory.yml)',
        trigger: '-',
        disabledExtra: 0,
        delaySec: 0,
      });
      continue;
    }

    const repoDetail = await ghRequest(
      token,
      'GET',
      `/repos/${encodeURIComponent(opts.org)}/${encodeURIComponent(repoName)}`,
    );
    if (!repoDetail.ok || !repoDetail.json?.parent) {
      results.push({
        repo: repoName,
        upstream: '',
        behind: null,
        category: 'skipped',
        statusText: `skipped (parent not found, HTTP ${repoDetail.status})`,
        trigger: '-',
        disabledExtra: 0,
        delaySec: 0,
      });
      continue;
    }

    const defaultBranch = repoDetail.json.default_branch;
    const parentFull = repoDetail.json.parent.full_name;
    const parentOwner = repoDetail.json.parent.owner?.login;
    const parentBranch = repoDetail.json.parent.default_branch;

    const cmp = await ghRequest(
      token,
      'GET',
      `/repos/${encodeURIComponent(opts.org)}/${encodeURIComponent(repoName)}/compare/${encodeURIComponent(defaultBranch)}...${encodeURIComponent(parentOwner)}:${encodeURIComponent(parentBranch)}`,
    );

    let behind = null;
    if (cmp.ok) {
      behind = typeof cmp.json?.ahead_by === 'number' ? cmp.json.ahead_by : 0;
    } else {
      console.warn(`[warn] Compare failed for ${repoName} (${parentFull}): HTTP ${cmp.status} — will attempt merge-upstream`);
      behind = -1; // Unknown: attempt merge-upstream
    }

    if (behind === 0 && !opts.forceDispatch) {
      console.log(`  [ok] ${repoName} (${defaultBranch}) is up-to-date with ${parentFull}`);
      results.push({
        repo: repoName,
        upstream: parentFull,
        behind: 0,
        category: 'upToDate',
        statusText: 'up-to-date',
        trigger: '-',
        disabledExtra: 0,
        delaySec: 0,
      });
      continue;
    }

    actionable.push({
      repoName,
      defaultBranch,
      parentFull,
      behind,
      atlasWfId: atlasWf.id,
      atlasWfState: atlasWf.state,
    });
  }

  // Randomize order of actionable repos so no repo is permanently last.
  shuffleInPlace(actionable);
  console.log(`[sync] ${actionable.length} repo(s) require sync or dispatch.`);

  let authErrors = 0;

  // Phase 2: Sync actionable repos sequentially with random jitter between each.
  for (let i = 0; i < actionable.length; i += 1) {
    const item = actionable[i];
    const { repoName, defaultBranch, parentFull, behind, atlasWfId, atlasWfState } = item;
    const hasMore = i < actionable.length - 1;

    if (opts.dryRun) {
      console.log(`  [dry-run] Would sync ${repoName} (${defaultBranch}) from ${parentFull} (behind=${behind})`);
      results.push({
        repo: repoName,
        upstream: parentFull,
        behind: behind < 0 ? null : behind,
        category: 'dryRun',
        statusText: behind === 0 ? 'dry-run (force-dispatch)' : `dry-run (behind by ${behind < 0 ? '?' : behind})`,
        trigger: '-',
        disabledExtra: 0,
        delaySec: 0,
      });
      continue;
    }

    // Re-enable atlas-observatory.yml if GitHub ever disabled it.
    if (atlasWfState !== 'active') {
      await ghRequest(
        token,
        'PUT',
        `/repos/${encodeURIComponent(opts.org)}/${encodeURIComponent(repoName)}/actions/workflows/${atlasWfId}/enable`,
      );
    }

    const syncStartedMs = Date.now();
    let statusText = '';
    let category = 'synced';
    let trigger = '-';
    let disabledExtra = 0;
    let shouldWaitAfter = false;

    if (behind !== 0) {
      console.log(`[sync] (${i + 1}/${actionable.length}) Merging upstream ${parentFull} -> ${repoName}:${defaultBranch} (behind=${behind})...`);
      const mergeRes = await ghRequest(
        token,
        'POST',
        `/repos/${encodeURIComponent(opts.org)}/${encodeURIComponent(repoName)}/merge-upstream`,
        { branch: defaultBranch },
      );

      if (mergeRes.ok) {
        const mergeType = mergeRes.json?.merge_type || 'merged';
        if (mergeType === 'none') {
          statusText = 'up-to-date (no-op)';
          category = 'upToDate';
        } else {
          statusText = `synced (${mergeType})`;
          category = 'synced';
          disabledExtra = await disableExtraActiveWorkflows(token, opts.org, repoName, opts.workflowFile);
          const newHeadSha = await getBranchHeadSha(token, opts.org, repoName, defaultBranch);
          const trig = await ensureObservatoryTriggered(
            token,
            opts.org,
            repoName,
            defaultBranch,
            atlasWfId,
            newHeadSha,
            syncStartedMs,
          );
          trigger = trig.triggeredBy;
          shouldWaitAfter = true;
        }
      } else if (mergeRes.status === 409) {
        statusText = `conflict (409: ${mergeRes.json?.message || 'merge conflict'})`;
        category = 'conflict';
        console.warn(`  [conflict] ${repoName}: ${statusText}`);
      } else {
        const msg = mergeRes.json?.message || 'unknown error';
        if (mergeRes.status === 401 || mergeRes.status === 403) authErrors += 1;
        statusText = `error (HTTP ${mergeRes.status}: ${msg})`;
        category = 'error';
        console.error(`  [error] ${repoName}: ${statusText}`);
      }
    } else if (opts.forceDispatch) {
      console.log(`[sync] (${i + 1}/${actionable.length}) Force-dispatching ${repoName}:${defaultBranch}...`);
      const disp = await ghRequest(
        token,
        'POST',
        `/repos/${encodeURIComponent(opts.org)}/${encodeURIComponent(repoName)}/actions/workflows/${atlasWfId}/dispatches`,
        { ref: defaultBranch },
      );
      if (disp.ok) {
        statusText = 'dispatched (forced)';
        category = 'dispatched';
        trigger = 'workflow_dispatch';
        shouldWaitAfter = true;
      } else {
        if (disp.status === 401 || disp.status === 403) authErrors += 1;
        statusText = `dispatch error (HTTP ${disp.status}: ${disp.json?.message || 'unknown'})`;
        category = 'error';
      }
    }

    let delaySec = 0;
    if (shouldWaitAfter && hasMore && opts.maxDelay > 0) {
      delaySec = randomInt(opts.minDelay, opts.maxDelay);
      console.log(`  [jitter] Waiting ${delaySec}s before next repo...`);
      await sleep(delaySec * 1000);
    }

    results.push({
      repo: repoName,
      upstream: parentFull,
      behind: behind < 0 ? null : behind,
      category,
      statusText,
      trigger,
      disabledExtra,
      delaySec,
    });
  }

  // Sort summary stably by repo name for readable tables.
  results.sort((a, b) => a.repo.localeCompare(b.repo));
  const summaryMd = buildSummaryMarkdown(opts, results, startedAtIso);
  console.log('\n' + summaryMd);

  if (opts.summaryOut) {
    fs.appendFileSync(opts.summaryOut, summaryMd + '\n', 'utf8');
  }

  if (actionable.length > 0 && authErrors === actionable.length) {
    console.error('ERROR: All actionable repos failed with HTTP 401/403. Check ORG_FORK_SYNC_TOKEN permissions (Contents: write, Workflows: write, Actions: write).');
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
