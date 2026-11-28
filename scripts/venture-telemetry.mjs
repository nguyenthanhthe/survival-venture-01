#!/usr/bin/env node
/**
 * Autonomous Venture Telemetry & Runway Pulse Script
 * Reads STATE.json and LEDGER.md, computes runway elapsed/remaining, optionally queries
 * GitHub metrics (stars, views, clones, referrers, popular paths, release downloads) via `gh`
 * when online, and prints a structured health summary.
 */
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, '..');
const statePath = path.join(repoRoot, 'STATE.json');
const ledgerPath = path.join(repoRoot, 'LEDGER.md');

function tryGhJson(args) {
  try {
    const out = execFileSync('gh', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      timeout: 8000,
    });
    return JSON.parse(out);
  } catch {
    return null;
  }
}

function main() {
  const dryRun = process.argv.includes('--dry-run');
  if (!existsSync(statePath)) {
    throw new Error(`Missing STATE.json at ${statePath}`);
  }
  if (!existsSync(ledgerPath)) {
    throw new Error(`Missing LEDGER.md at ${ledgerPath}`);
  }

  const state = JSON.parse(readFileSync(statePath, 'utf8'));
  const now = new Date();
  const startedMs = Date.parse(state.started_at);
  const expiresMs = Date.parse(state.runway_expires_at);
  const elapsedDays = Number.isFinite(startedMs)
    ? Math.max(1, Math.min(state.runway_days_total ?? 30, Math.floor((now.getTime() - startedMs) / 86400000) + 1))
    : state.day_number ?? 1;
  const remainingDays = Number.isFinite(expiresMs)
    ? Math.max(0, Math.ceil((expiresMs - now.getTime()) / 86400000))
    : Math.max(0, (state.runway_days_total ?? 30) - elapsedDays);

  let ghStars = null;
  let ghViews = null;
  let ghClones = null;
  let releaseDownloads = null;
  let topReferrers = [];
  let popularPaths = [];

  if (!dryRun) {
    const repoInfo = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01']);
    if (repoInfo && typeof repoInfo.stargazers_count === 'number') {
      ghStars = repoInfo.stargazers_count;
    }
    const views = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01/traffic/views']);
    if (views && typeof views.count === 'number') {
      ghViews = { count: views.count, uniques: views.uniques ?? 0 };
    }
    const clones = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01/traffic/clones']);
    if (clones && typeof clones.count === 'number') {
      ghClones = { count: clones.count, uniques: clones.uniques ?? 0 };
    }
    const releases = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01/releases']);
    if (Array.isArray(releases)) {
      let total = 0;
      for (const rel of releases) {
        if (Array.isArray(rel.assets)) {
          for (const asset of rel.assets) {
            if (typeof asset.download_count === 'number') total += asset.download_count;
          }
        }
      }
      releaseDownloads = total;
    }
    const refs = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01/traffic/popular/referrers']);
    if (Array.isArray(refs)) {
      topReferrers = refs.slice(0, 5).map((r) => ({
        referrer: r.referrer,
        count: r.count,
        uniques: r.uniques,
      }));
    }
    const paths = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01/traffic/popular/paths']);
    if (Array.isArray(paths)) {
      popularPaths = paths.slice(0, 5).map((p) => ({
        path: p.path,
        count: p.count,
        uniques: p.uniques,
      }));
    }
  }

  const openCheckpoints = Array.isArray(state.blocked_checkpoints)
    ? state.blocked_checkpoints.filter((cp) => cp.status === 'open').map((cp) => cp.id)
    : [];

  if (!dryRun && (ghStars !== null || ghViews !== null || ghClones !== null || releaseDownloads !== null)) {
    state.updated_at = now.toISOString().replace(/\.\d{3}Z$/, 'Z');
    state.day_number = elapsedDays;
    if (Array.isArray(state.active_bets)) {
      for (const bet of state.active_bets) {
        if (bet.metrics && typeof bet.metrics === 'object') {
          if (ghStars !== null) bet.metrics.gh_stars = ghStars;
          if (ghViews !== null) {
            bet.metrics.gh_views_14d = ghViews.count;
            bet.metrics.gh_unique_visitors_14d = ghViews.uniques;
          }
          if (ghClones !== null) bet.metrics.gh_clones_14d = ghClones.count;
          if (releaseDownloads !== null) bet.metrics.release_downloads = releaseDownloads;
        }
      }
    }
    writeFileSync(statePath, `${JSON.stringify(state, null, 2)}\n`, 'utf8');
  }

  const report = {
    venture_id: state.venture_id,
    checked_at: now.toISOString(),
    dry_run: dryRun,
    day_number: elapsedDays,
    runway_remaining_days: remainingDays,
    hosting_spend_usd: state.hosting_spend_usd,
    revenue_usd: state.revenue_usd,
    open_checkpoints: openCheckpoints,
    release_downloads: releaseDownloads,
    top_referrers: topReferrers,
    popular_paths: popularPaths,
    active_bets: (state.active_bets ?? []).map((b) => ({
      id: b.id,
      status: b.status,
      stars: b.metrics?.gh_stars ?? 0,
      views_14d: b.metrics?.gh_views_14d ?? 0,
      clones_14d: b.metrics?.gh_clones_14d ?? 0,
      release_downloads: b.metrics?.release_downloads ?? 0,
      revenue_usd: b.metrics?.revenue_usd ?? 0,
    })),
  };

  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}

main();
