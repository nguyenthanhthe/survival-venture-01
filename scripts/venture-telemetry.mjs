#!/usr/bin/env node
/**
 * Autonomous Venture Telemetry & Runway Pulse Script
 * Reads STATE.json and LEDGER.md, computes runway elapsed/remaining, optionally queries
 * GitHub metrics via `gh` when online, and prints a structured health summary.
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
  if (!dryRun) {
    const repoInfo = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01']);
    if (repoInfo && typeof repoInfo.stargazers_count === 'number') {
      ghStars = repoInfo.stargazers_count;
    }
    const views = tryGhJson(['api', 'repos/nguyenthanhthe/survival-venture-01/traffic/views']);
    if (views && typeof views.count === 'number') {
      ghViews = { count: views.count, uniques: views.uniques ?? 0 };
    }
  }

  const openCheckpoints = Array.isArray(state.blocked_checkpoints)
    ? state.blocked_checkpoints.filter((cp) => cp.status === 'open').map((cp) => cp.id)
    : [];

  if (!dryRun && (ghStars !== null || ghViews !== null)) {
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
    active_bets: (state.active_bets ?? []).map((b) => ({
      id: b.id,
      status: b.status,
      stars: b.metrics?.gh_stars ?? 0,
      revenue_usd: b.metrics?.revenue_usd ?? 0,
    })),
  };

  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
}

main();
