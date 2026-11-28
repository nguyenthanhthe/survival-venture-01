import { describe, expect, it } from 'vitest';
import {
  GHA_PLAN_ALLOWANCES_2026,
  GHA_RUNNER_RATES_2026,
  MAX_MATRIX_EXPANSION_PER_JOB,
  resolveRunnerRate,
  simulateGhaCost,
} from '../src/cost/index.js';

describe('PG-03: 2026 GitHub Actions Cost & Whole-Minute Rounding Simulator', () => {
  it('resolves verified November 2026 runner rates accurately across OS, arch, vCPU, self-hosted & fallback', () => {
    expect(resolveRunnerRate('ubuntu-slim').ratePerMinuteUsd).toBe(0.002);
    expect(resolveRunnerRate('ubuntu-latest').ratePerMinuteUsd).toBe(0.006);
    expect(resolveRunnerRate('ubuntu-24.04-arm').ratePerMinuteUsd).toBe(0.005);
    expect(resolveRunnerRate('windows-latest').ratePerMinuteUsd).toBe(0.01);
    expect(resolveRunnerRate('windows-11-arm').ratePerMinuteUsd).toBe(0.008);
    expect(resolveRunnerRate('macos-latest').ratePerMinuteUsd).toBe(0.062);
    expect(resolveRunnerRate('macos-15-xlarge').ratePerMinuteUsd).toBe(0.124);
    expect(resolveRunnerRate('ubuntu-24.04-8-cores').ratePerMinuteUsd).toBe(0.024);
    expect(resolveRunnerRate('ubuntu-24.04-arm-8-cores').ratePerMinuteUsd).toBe(0.02);
    expect(resolveRunnerRate('ubuntu-24.04-gpu-t4').ratePerMinuteUsd).toBe(0.052);
    expect(resolveRunnerRate('windows-2025-4-cores').ratePerMinuteUsd).toBe(0.02);
    expect(resolveRunnerRate(['self-hosted', 'linux', 'x64']).ratePerMinuteUsd).toBe(0);
    expect(resolveRunnerRate(['self-hosted', 'linux', 'x64']).isSelfHosted).toBe(true);
    expect(resolveRunnerRate('custom-runner').isEstimatedFallback).toBe(true);
    expect(resolveRunnerRate('custom-runner').ratePerMinuteUsd).toBe(GHA_RUNNER_RATES_2026.unknownFallback);
  });

  it('enforces exact whole-minute ceiling rounding across 0s, 1s, 60s, 61s, and 95s boundaries', () => {
    const wf = `on: push
jobs:
  unit:
    runs-on: ubuntu-latest
    steps:
      - run: echo ok
`;
    const r0 = simulateGhaCost(wf, { runsPerMonth: 100, avgDurationSec: 0 });
    expect(r0.jobs[0]?.billedMinutesPerRun).toBe(0);
    expect(r0.monthlyBilledCostUsd).toBe(0);

    const r1 = simulateGhaCost(wf, { runsPerMonth: 100, avgDurationSec: 1 });
    expect(r1.jobs[0]?.billedMinutesPerRun).toBe(1);
    expect(r1.jobs[0]?.roundingWasteSecPerRun).toBe(59);
    expect(r1.monthlyBilledCostUsd).toBe(0.6);

    const r60 = simulateGhaCost(wf, { runsPerMonth: 100, avgDurationSec: 60 });
    expect(r60.jobs[0]?.billedMinutesPerRun).toBe(1);
    expect(r60.jobs[0]?.roundingWasteSecPerRun).toBe(0);
    expect(r60.monthlyRoundingWasteUsd).toBe(0);

    const r61 = simulateGhaCost(wf, { runsPerMonth: 100, avgDurationSec: 61 });
    expect(r61.jobs[0]?.billedMinutesPerRun).toBe(2);
    expect(r61.jobs[0]?.roundingWasteSecPerRun).toBe(59);
    expect(r61.monthlyBilledCostUsd).toBe(1.2);

    const r95 = simulateGhaCost(wf, { runsPerMonth: 300, avgDurationSec: 95 });
    expect(r95.jobs[0]?.billedMinutesPerRun).toBe(2);
    expect(r95.jobs[0]?.roundingWasteSecPerRun).toBe(25);
    // 300 runs * 2 billed mins * $0.006 = $3.60; exact = 300 * (95/60) * 0.006 = $2.85; waste = $0.75
    expect(r95.monthlyBilledCostUsd).toBe(3.6);
    expect(r95.monthlyRawExactCostUsd).toBe(2.85);
    expect(r95.monthlyRoundingWasteUsd).toBe(0.75);
  });

  it('expands cartesian matrix applying exclude BEFORE include, augmenting matching rows & appending new rows, and caps DoS at 256', () => {
    const matrixWf = `on: push
jobs:
  test:
    runs-on: \${{ matrix.os }}
    strategy:
      matrix:
        os: [ubuntu-latest, macos-latest]
        node: [20, 22]
        exclude:
          - os: macos-latest
            node: 20
        include:
          - os: ubuntu-latest
            node: 22
            extra: true
          - os: windows-latest
            node: 22
    steps:
      - run: npm test
`;
    const res = simulateGhaCost(matrixWf, { runsPerMonth: 100, avgDurationSec: 60 });
    // 2x2=4 - 1 excluded = 3; 1 include augments existing (ubuntu-latest, 22), 1 include appends (windows-latest, 22) -> 4 total!
    expect(res.totalExpandedJobs).toBe(4);
    expect(res.matrixTruncated).toBe(false);
    const augmented = res.jobs.find(
      (j) => j.matrixValues['os'] === 'ubuntu-latest' && j.matrixValues['node'] === 22,
    );
    expect(augmented?.matrixValues['extra']).toBe(true);

    // DoS cap test: 20 * 20 = 400 -> capped at 256
    const hugeWf = `on: push
jobs:
  bomb:
    runs-on: ubuntu-latest
    strategy:
      matrix:
        a: [${Array.from({ length: 20 }, (_, i) => i).join(', ')}]
        b: [${Array.from({ length: 20 }, (_, i) => i).join(', ')}]
    steps:
      - run: echo x
`;
    const bombRes = simulateGhaCost(hugeWf, { runsPerMonth: 10, avgDurationSec: 60 });
    expect(bombRes.totalExpandedJobs).toBe(MAX_MATRIX_EXPANSION_PER_JOB);
    expect(bombRes.matrixTruncated).toBe(true);
  });

  it('computes all 3 plan comparisons ($12 / $18 / $300) and non-double-counted combined savings across all 6 recommendations', () => {
    const costlyWf = `on:
  pull_request:
jobs:
  macos_check:
    runs-on: macos-latest
    steps:
      - run: npm ci && npm test
  lint:
    runs-on: ubuntu-latest
    steps:
      - run: echo lint
  build_a:
    runs-on: ubuntu-latest
    steps:
      - run: npm ci && vite build
  build_b:
    runs-on: ubuntu-latest
    steps:
      - run: npm ci && vite build
`;
    // At 75s: billed 2m -> 25% cache speedup = 56.25s -> billed 1m (real whole-minute drop!)
    const res = simulateGhaCost(costlyWf, { runsPerMonth: 300, avgDurationSec: 75 });
    expect(res.planComparisons).toHaveLength(3);
    expect(res.planComparisons.map((p) => p.includedAllowanceUsd)).toEqual(
      GHA_PLAN_ALLOWANCES_2026.map((p) => p.includedAllowanceUsd),
    );
    expect(res.planComparisons[0]?.withinAllowance).toBe(false); // exceeds Free $12
    expect(res.planComparisons[2]?.withinAllowance).toBe(true);  // within Enterprise $300

    const recIds = res.recommendations.map((r) => r.id);
    expect(recIds).toContain('macos-to-linux');
    expect(recIds).toContain('linux-to-slim');
    expect(recIds).toContain('x64-to-arm64');
    expect(recIds).toContain('consolidate-short-jobs');
    expect(recIds).toContain('add-dependency-cache');
    expect(recIds).toContain('add-concurrency');

    // Non-double-counted combined savings invariant
    expect(res.optimizedMonthlyCostUsd).toBeGreaterThanOrEqual(0);
    expect(res.optimizedMonthlyCostUsd).toBeLessThanOrEqual(res.monthlyBilledCostUsd);
    expect(res.estimatedMonthlySavingsUsd).toBeCloseTo(
      res.monthlyBilledCostUsd - res.optimizedMonthlyCostUsd,
      2,
    );
    expect(res.summary).toEqual({
      currentUsd: res.monthlyBilledCostUsd,
      optimizedUsd: res.optimizedMonthlyCostUsd,
      savingsUsd: res.estimatedMonthlySavingsUsd,
    });

    // At 95s: 95*0.75 = 71.25s -> still bills 2 whole minutes, so cache truthfully reports $0 (omitted)
    const res95 = simulateGhaCost(costlyWf, { runsPerMonth: 300, avgDurationSec: 95 });
    expect(res95.recommendations.map((r) => r.id)).not.toContain('add-dependency-cache');
  });
});
