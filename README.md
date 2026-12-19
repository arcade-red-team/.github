# `arcade-red-team/.github` — GitHub Atlas Fork Observatory & Zero-Secret OIDC Federation

Central reusable workflow and WASM `RULATLS2` static Pages builder powering longitudinal software-architecture observatories across public forks and reverse-federating verified architecture snapshots to **[github-atlas.com](https://github-atlas.com)**.

## Quick Start (Thin Caller Workflow)

Enable GitHub Pages (**Source: GitHub Actions**) on any public fork, then add `.github/workflows/atlas-observatory.yml`:

```yaml
name: GitHub Atlas Architecture Observatory

on:
  push:
    branches: [main, master]
  pull_request:
  workflow_dispatch:

permissions:
  contents: read
  pages: write
  id-token: write
  pull-requests: write

concurrency:
  group: atlas-observatory-${{ github.ref }}
  cancel-in-progress: true

jobs:
  observatory:
    uses: arcade-red-team/.github/.github/workflows/atlas-observatory-reusable.yml@main
    with:
      source-path: "."
      language: "python"
      rulite-lang: "python"
      language-label: "Python"
      exclude-dirs: "tests,docs,examples"
```

## What Every Run Produces

1. **Interactive GitHub Pages Observatory (`https://<owner>.github.io/<repo>/`)**:
   - Browser-verifiable `store.wasm` + `RULATLS2` columnar tiles (`/atlas/v1/tiles/<sha256>.rulatls2`)
   - Algorithm-tagged `calc_receipt_v2` cryptographic proof (`/atlas/v1/receipts/<sha256>.json`)
   - Longitudinal append-only sync & PR timeline (`/atlas/v1/ledger.jsonl`) without polluting git history
   - Dual-engine scorecard (`rulite-codegraph` WASM + `arcade-agent` v0.7.0 ECSA 2017 smells)
2. **Zero-Secret Reverse Publishing (`POST https://github-atlas.com/_federate/publish`)**:
   - Authenticated purely via GitHub Actions OIDC (`id-token: write`, `aud: https://github-atlas.com`) — zero static API keys or secrets.
   - Upstream-equivalent commits update the canonical `https://github-atlas.com/<upstream_owner>/<repo>?view=xray` X-Ray view; fork PRs publish isolated PR previews (`/_federate/pr/<fork_owner>/<repo>/<pr>`).

## Org-Level Scheduled Fork Sync

`.github/workflows/sync-forks-observatory.yml` runs twice daily (`03:17 UTC` and `15:17 UTC`) via `atlas-observatory/sync_org_forks.mjs` to keep all observatory forks in sync without placing cron triggers on individual forks:

- Discovers all non-archived org forks containing `.github/workflows/atlas-observatory.yml`.
- Skips forks that are already up-to-date with upstream (`ahead_by == 0`).
- For forks behind upstream, shuffles execution order, calls GitHub's `merge-upstream` API, disables any newly introduced upstream workflows, ensures `atlas-observatory.yml` runs once (without duplicate `concurrency` cancellations), and waits a random **3–5 minute** jitter between synced repos.

**Credentials:** Add either GitHub App secrets (`ORG_FORK_SYNC_APP_ID` + `ORG_FORK_SYNC_APP_PRIVATE_KEY`) or a PAT secret (`ORG_FORK_SYNC_TOKEN`) at the org or `.github` repo level:
- A **fine-grained PAT** owned by `arcade-red-team` (All repositories) with `Contents: Read and write`, `Workflows: Read and write`, and `Actions: Read and write`; or
- A **classic PAT** with scopes `public_repo` and `workflow`.
