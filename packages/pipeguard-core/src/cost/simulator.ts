import { isMap, isSeq } from 'yaml';
import {
  asYamlMap,
  getMapEntries,
  getMapEntry,
  getScalarString,
  getSeqItems,
  parseYamlStream,
  type ParsedYamlStream,
} from '../parsers/yaml-ast.js';
import {
  DEPENDENCY_INSTALL_RE,
  inspectWorkflowConcurrency,
  isAppleWorkloadJob,
  shouldRequireWorkflowConcurrency,
} from '../rules/gha/expressions.js';
import type {
  CostOptimizationRecommendation,
  CostSimulationOptions,
  CostSimulationResult,
  PlanAllowanceComparison,
  RunnerRateInfo,
  SimulatedJobCost,
} from '../types.js';
import {
  expandJobMatrix,
  formatMatrixDisplayName,
  resolveRunsOnLabels,
} from './matrix.js';
import {
  GHA_PLAN_ALLOWANCES_2026,
  GHA_RUNNER_RATES_2026,
  resolveRunnerRate,
} from './rates-2026.js';

const DEFAULT_RUNS_PER_MONTH = 300;
const DEFAULT_AVG_DURATION_SEC = 95;

const LIGHTWEIGHT_JOB_RE = /\b(?:lint|format|prettier|eslint|docs?|audit|check|validate|label|triage|spell)\b/i;
const HEAVY_BUILD_RE = /\b(?:docker\s+build|buildx|cargo\s+build|mvn\s+|gradle\b|webpack|vite\s+build|next\s+build|cmake|gcc|g\+\+|make\b|playwright|cypress)\b/i;

function round2(n: number): number {
  return Math.round((n + Number.EPSILON) * 100) / 100;
}

function round4(n: number): number {
  return Math.round((n + Number.EPSILON) * 10000) / 10000;
}

function billedMinutes(durationSec: number): number {
  if (durationSec <= 0) return 0;
  return Math.ceil(durationSec / 60);
}

interface AnalyzedJobMeta {
  sim: SimulatedJobCost;
  isApple: boolean;
  isLightweight: boolean;
  needsDepCache: boolean;
}

function targetArm64RateForLinuxX64(runner: RunnerRateInfo): number {
  if (runner.vcpu <= 2) return GHA_RUNNER_RATES_2026.ubuntuStandardArm64;
  if (runner.vcpu === 4 || runner.vcpu === 8 || runner.vcpu === 16) {
    return Number(((runner.vcpu / 4) * GHA_RUNNER_RATES_2026.ubuntuArm64Per4Cores).toFixed(4));
  }
  return runner.ratePerMinuteUsd;
}

/**
 * Simulates monthly GitHub Actions spend using verified November 2026 rates,
 * whole-minute ceiling rounding (`Math.ceil(durationSec / 60)`), plan allowance
 * comparisons, and 6 non-double-counted `$ savings/mo` optimization recommendations.
 */
export function simulateGhaCost(
  sourceOrParsed: string | ParsedYamlStream,
  options?: CostSimulationOptions,
): CostSimulationResult {
  const parsed = typeof sourceOrParsed === 'string'
    ? parseYamlStream(sourceOrParsed)
    : sourceOrParsed;

  const runsPerMonth =
    options?.runsPerMonth !== undefined && Number.isFinite(options.runsPerMonth)
      ? Math.max(0, Math.floor(options.runsPerMonth))
      : DEFAULT_RUNS_PER_MONTH;

  const avgDurationSec =
    options?.avgDurationSec !== undefined && Number.isFinite(options.avgDurationSec)
      ? Math.max(0, options.avgDurationSec)
      : DEFAULT_AVG_DURATION_SEC;

  const overrides = options?.jobDurationOverrides ?? {};

  const doc = parsed.docs[0];
  const rootMap = doc && isMap(doc.contents) ? doc.contents : null;

  const analyzedJobs: AnalyzedJobMeta[] = [];
  let totalJobDefinitions = 0;
  let matrixTruncated = false;
  let hasSelfHostedJobs = false;

  const needsConcurrency =
    rootMap && doc
      ? shouldRequireWorkflowConcurrency(rootMap, doc) &&
        !inspectWorkflowConcurrency(rootMap, doc).cancelInProgressTrue
      : false;

  if (rootMap && doc) {
    const jobsEntry = getMapEntry(rootMap, 'jobs', doc);
    const jobsMap = jobsEntry ? asYamlMap(jobsEntry.valueNode, doc) : null;

    if (jobsMap) {
      for (const jobEntry of getMapEntries(jobsMap, doc)) {
        const jobMap = asYamlMap(jobEntry.valueNode, doc);
        if (!jobMap) continue;
        totalJobDefinitions += 1;

        const jobId = jobEntry.key;
        const jobNameEntry = getMapEntry(jobMap, 'name', doc);
        const jobName = jobNameEntry ? (getScalarString(jobNameEntry.valueNode, doc) ?? '') : '';

        const usesEntry = getMapEntry(jobMap, 'uses', doc);
        const runsOnEntry = getMapEntry(jobMap, 'runs-on', doc);
        const stepsEntry = getMapEntry(jobMap, 'steps', doc);
        const isReusableWorkflowCall =
          usesEntry !== undefined && runsOnEntry === undefined && stepsEntry === undefined;

        // Inspect steps for Apple workload, lightweight classification, and dependency cache opportunity
        const stepUsesList: string[] = [];
        const stepRunsList: string[] = [];
        let hasCacheActionOrSetupCache = false;
        let hasDepInstall = false;
        let hasHeavyBuild = false;

        if (stepsEntry && isSeq(stepsEntry.valueNode)) {
          for (const stepNode of getSeqItems(stepsEntry.valueNode, doc)) {
            const stepMap = asYamlMap(stepNode, doc);
            if (!stepMap) continue;
            const sUsesEntry = getMapEntry(stepMap, 'uses', doc);
            const sUses = sUsesEntry ? (getScalarString(sUsesEntry.valueNode, doc) ?? '') : '';
            const sRunEntry = getMapEntry(stepMap, 'run', doc);
            const sRun = sRunEntry ? (getScalarString(sRunEntry.valueNode, doc) ?? '') : '';
            const sWithEntry = getMapEntry(stepMap, 'with', doc);
            const sWithMap = sWithEntry ? asYamlMap(sWithEntry.valueNode, doc) : null;

            if (sUses.length > 0) {
              stepUsesList.push(sUses);
              if (/^actions\/cache(?:@|$)/i.test(sUses) || /\/cache(?:@|$)/i.test(sUses)) {
                hasCacheActionOrSetupCache = true;
              }
              if (/^actions\/setup-/i.test(sUses) && sWithMap) {
                const cacheOpt = getMapEntry(sWithMap, 'cache', doc);
                if (cacheOpt?.valueNode) {
                  hasCacheActionOrSetupCache = true;
                }
              }
            }
            if (sRun.length > 0) {
              stepRunsList.push(sRun);
              if (DEPENDENCY_INSTALL_RE.test(sRun)) {
                hasDepInstall = true;
              }
              if (HEAVY_BUILD_RE.test(sRun)) {
                hasHeavyBuild = true;
              }
            }
          }
        }

        const isApple = isAppleWorkloadJob(jobId, jobName, stepUsesList, stepRunsList);
        const hasOverride = Object.prototype.hasOwnProperty.call(overrides, jobId);
        const rawOverride = hasOverride ? overrides[jobId] : undefined;
        const jobDurationSec =
          rawOverride !== undefined && Number.isFinite(rawOverride)
            ? Math.max(0, rawOverride)
            : avgDurationSec;

        const isLightweight =
          !isReusableWorkflowCall &&
          !hasHeavyBuild &&
          (LIGHTWEIGHT_JOB_RE.test(jobId) ||
            LIGHTWEIGHT_JOB_RE.test(jobName) ||
            jobDurationSec <= 60);

        const needsDepCache = !isReusableWorkflowCall && hasDepInstall && !hasCacheActionOrSetupCache;

        const matrix = expandJobMatrix(jobMap, doc);
        if (matrix.truncated) {
          matrixTruncated = true;
        }

        for (const row of matrix.rows) {
          const labels = isReusableWorkflowCall
            ? []
            : resolveRunsOnLabels(runsOnEntry?.valueNode, doc, row);

          const runner: RunnerRateInfo = isReusableWorkflowCall
            ? {
                matchedPattern: 'reusable-workflow',
                os: 'unknown',
                arch: 'unknown',
                vcpu: 0,
                ratePerMinuteUsd: 0,
                isSelfHosted: false,
                isEstimatedFallback: false,
              }
            : resolveRunnerRate(labels);

          if (runner.isSelfHosted) {
            hasSelfHostedJobs = true;
          }

          const durationSec = isReusableWorkflowCall ? 0 : jobDurationSec;
          const exactMinutesPerRun = durationSec / 60;
          const billedMinutesPerRun = billedMinutes(durationSec);
          const roundingWasteSecPerRun = Math.max(0, billedMinutesPerRun * 60 - durationSec);
          const rawExactCostPerRunUsd = exactMinutesPerRun * runner.ratePerMinuteUsd;
          const billedCostPerRunUsd = billedMinutesPerRun * runner.ratePerMinuteUsd;
          const roundingWastePerRunUsd = Math.max(0, billedCostPerRunUsd - rawExactCostPerRunUsd);

          const monthlyBilledMinutes = billedMinutesPerRun * runsPerMonth;
          const monthlyRawExactCostUsd = rawExactCostPerRunUsd * runsPerMonth;
          const monthlyBilledCostUsd = billedCostPerRunUsd * runsPerMonth;
          const monthlyRoundingWasteUsd = Math.max(0, monthlyBilledCostUsd - monthlyRawExactCostUsd);

          const sim: SimulatedJobCost = {
            jobId,
            displayName: formatMatrixDisplayName(jobId, row),
            matrixValues: row,
            resolvedRunnerLabel: isReusableWorkflowCall
              ? 'reusable-workflow'
              : (labels.length > 0 ? labels.join(', ') : 'unspecified'),
            runner,
            isReusableWorkflowCall,
            durationSec,
            exactMinutesPerRun: round4(exactMinutesPerRun),
            billedMinutesPerRun,
            roundingWasteSecPerRun,
            rawExactCostPerRunUsd: round4(rawExactCostPerRunUsd),
            billedCostPerRunUsd: round4(billedCostPerRunUsd),
            roundingWastePerRunUsd: round4(roundingWastePerRunUsd),
            monthlyBilledMinutes,
            monthlyRawExactCostUsd: round2(monthlyRawExactCostUsd),
            monthlyBilledCostUsd: round2(monthlyBilledCostUsd),
            monthlyRoundingWasteUsd: round2(monthlyRoundingWasteUsd),
          };

          analyzedJobs.push({
            sim,
            isApple,
            isLightweight,
            needsDepCache,
          });
        }
      }
    }
  }

  // Accumulate unrounded totals first to eliminate IEEE-754 drift
  let perRunRawExactUnrounded = 0;
  let perRunBilledUnrounded = 0;
  let monthlyBilledMinutes = 0;
  let monthlyRawExactUnrounded = 0;
  let monthlyBilledUnrounded = 0;

  for (const item of analyzedJobs) {
    const rate = item.sim.runner.ratePerMinuteUsd;
    const exactPerRun = (item.sim.durationSec / 60) * rate;
    const billedPerRun = item.sim.billedMinutesPerRun * rate;
    perRunRawExactUnrounded += exactPerRun;
    perRunBilledUnrounded += billedPerRun;
    monthlyBilledMinutes += item.sim.monthlyBilledMinutes;
    monthlyRawExactUnrounded += exactPerRun * runsPerMonth;
    monthlyBilledUnrounded += billedPerRun * runsPerMonth;
  }

  const perRunRawExactCostUsd = round4(perRunRawExactUnrounded);
  const perRunBilledCostUsd = round4(perRunBilledUnrounded);
  const perRunRoundingWasteUsd = round4(Math.max(0, perRunBilledCostUsd - perRunRawExactCostUsd));

  const monthlyRawExactCostUsd = round2(monthlyRawExactUnrounded);
  const monthlyBilledCostUsd = round2(monthlyBilledUnrounded);
  const monthlyRoundingWasteUsd = round2(Math.max(0, monthlyBilledCostUsd - monthlyRawExactCostUsd));
  const roundingWastePercent =
    monthlyBilledUnrounded > 0
      ? round2(((monthlyBilledUnrounded - monthlyRawExactUnrounded) / monthlyBilledUnrounded) * 100)
      : 0;

  // Plan comparisons
  const planComparisons: PlanAllowanceComparison[] = GHA_PLAN_ALLOWANCES_2026.map((spec) => {
    const remainingAllowanceUsd = round2(Math.max(0, spec.includedAllowanceUsd - monthlyBilledCostUsd));
    const overageUsd = round2(Math.max(0, monthlyBilledCostUsd - spec.includedAllowanceUsd));
    return {
      plan: spec.plan,
      label: spec.label,
      includedAllowanceUsd: spec.includedAllowanceUsd,
      estimatedMonthlySpendUsd: monthlyBilledCostUsd,
      remainingAllowanceUsd,
      overageUsd,
      withinAllowance: monthlyBilledCostUsd <= spec.includedAllowanceUsd,
    };
  });

  // -------------------------------------------------------------------------
  // 6 Quantified Recommendations + Non-Double-Counted Combined Optimized Spend
  // -------------------------------------------------------------------------
  const recommendations: CostOptimizationRecommendation[] = [];

  // Track post-migration runner rates per expanded job (mutually exclusive: macOS -> slim -> ARM64)
  const postMigrationRates: number[] = analyzedJobs.map((j) => j.sim.runner.ratePerMinuteUsd);

  const macosSavingsJobs: string[] = [];
  let macosSavingsUnrounded = 0;

  const slimSavingsJobs: string[] = [];
  let slimSavingsUnrounded = 0;

  const arm64SavingsJobs: string[] = [];
  let arm64SavingsUnrounded = 0;

  for (let idx = 0; idx < analyzedJobs.length; idx += 1) {
    const item = analyzedJobs[idx];
    if (!item) continue;
    const { sim } = item;
    if (sim.isReusableWorkflowCall || sim.runner.isSelfHosted || sim.monthlyBilledMinutes === 0) {
      continue;
    }

    const currentRate = sim.runner.ratePerMinuteUsd;

    // 1. macOS -> ubuntu-24.04-arm (non-Apple workloads)
    if (sim.runner.os === 'macos' && !item.isApple) {
      const targetRate = GHA_RUNNER_RATES_2026.ubuntuStandardArm64;
      if (targetRate < currentRate) {
        postMigrationRates[idx] = targetRate;
        macosSavingsJobs.push(sim.displayName);
        macosSavingsUnrounded += (currentRate - targetRate) * sim.monthlyBilledMinutes;
      }
      continue;
    }

    // 2. Standard Linux x64 -> ubuntu-slim (lightweight jobs)
    if (
      sim.runner.os === 'linux' &&
      sim.runner.arch === 'x64' &&
      sim.runner.vcpu === 2 &&
      item.isLightweight &&
      currentRate > GHA_RUNNER_RATES_2026.ubuntuSlim
    ) {
      const targetRate = GHA_RUNNER_RATES_2026.ubuntuSlim;
      postMigrationRates[idx] = targetRate;
      slimSavingsJobs.push(sim.displayName);
      slimSavingsUnrounded += (currentRate - targetRate) * sim.monthlyBilledMinutes;
      continue;
    }

    // 3. Remaining Linux x64 -> Linux ARM64
    if (sim.runner.os === 'linux' && sim.runner.arch === 'x64') {
      const targetRate = targetArm64RateForLinuxX64(sim.runner);
      if (targetRate < currentRate) {
        postMigrationRates[idx] = targetRate;
        arm64SavingsJobs.push(sim.displayName);
        arm64SavingsUnrounded += (currentRate - targetRate) * sim.monthlyBilledMinutes;
      }
    }
  }

  const pushRec = (
    id: CostOptimizationRecommendation['id'],
    title: string,
    description: string,
    affectedJobs: string[],
    savingsUnrounded: number,
    effort: 'low' | 'medium',
  ): void => {
    const monthly = round2(Math.max(0, savingsUnrounded));
    if (monthly <= 0 || affectedJobs.length === 0) return;
    const pct = monthlyBilledUnrounded > 0
      ? round2((savingsUnrounded / monthlyBilledUnrounded) * 100)
      : 0;
    recommendations.push({
      id,
      title,
      description,
      affectedJobs: Array.from(new Set(affectedJobs)),
      estimatedMonthlySavingsUsd: monthly,
      estimatedAnnualSavingsUsd: round2(monthly * 12),
      savingsPercentOfWorkflow: Math.min(100, pct),
      effort,
    });
  };

  pushRec(
    'macos-to-linux',
    'Migrate non-Apple macOS jobs to Linux ARM64',
    'Non-Apple macOS runners cost $0.062/min (12.4x ubuntu-24.04-arm at $0.005/min). Migrating non-Apple jobs cuts runner spend by ~91.9%.',
    macosSavingsJobs,
    macosSavingsUnrounded,
    'low',
  );

  pushRec(
    'linux-to-slim',
    'Use ubuntu-slim for lightweight lint/check jobs',
    'Switch short or lightweight lint/audit/docs Linux jobs from ubuntu-latest ($0.006/min) to 1-vCPU ubuntu-slim ($0.002/min) for 66.7% savings.',
    slimSavingsJobs,
    slimSavingsUnrounded,
    'low',
  );

  pushRec(
    'x64-to-arm64',
    'Migrate Linux x64 jobs to ARM64 runners',
    'Switch standard Linux x64 jobs ($0.006/min) to ubuntu-24.04-arm ($0.005/min) for an immediate 16.7% runner cost reduction.',
    arm64SavingsJobs,
    arm64SavingsUnrounded,
    'low',
  );

  // 4. Consolidate short jobs sharing a runner label to eliminate whole-minute rounding waste
  const runnerGroups = new Map<string, number[]>();
  for (let idx = 0; idx < analyzedJobs.length; idx += 1) {
    const item = analyzedJobs[idx];
    if (!item) continue;
    const { sim } = item;
    if (
      sim.isReusableWorkflowCall ||
      sim.runner.isSelfHosted ||
      sim.durationSec <= 0 ||
      sim.durationSec % 60 === 0
    ) {
      continue;
    }
    const key = sim.resolvedRunnerLabel;
    const list = runnerGroups.get(key) ?? [];
    list.push(idx);
    runnerGroups.set(key, list);
  }

  let consolidateStandaloneSavings = 0;
  let consolidatePostMigrationSavings = 0;
  const consolidateAffected: string[] = [];

  for (const indices of runnerGroups.values()) {
    if (indices.length < 2) continue;
    let totalDurationSec = 0;
    let separateBilledMins = 0;
    let weightedCurrentRateSum = 0;
    let weightedPostRateSum = 0;

    for (const idx of indices) {
      const item = analyzedJobs[idx];
      if (!item) continue;
      totalDurationSec += item.sim.durationSec;
      separateBilledMins += item.sim.billedMinutesPerRun;
      weightedCurrentRateSum += item.sim.runner.ratePerMinuteUsd;
      weightedPostRateSum += postMigrationRates[idx] ?? item.sim.runner.ratePerMinuteUsd;
    }

    const mergedBilledMins = billedMinutes(totalDurationSec);
    const savedMinsPerRun = Math.max(0, separateBilledMins - mergedBilledMins);
    if (savedMinsPerRun > 0) {
      const avgCurrentRate = weightedCurrentRateSum / indices.length;
      const avgPostRate = weightedPostRateSum / indices.length;
      consolidateStandaloneSavings += savedMinsPerRun * avgCurrentRate * runsPerMonth;
      consolidatePostMigrationSavings += savedMinsPerRun * avgPostRate * runsPerMonth;
      for (const idx of indices) {
        const item = analyzedJobs[idx];
        if (item) consolidateAffected.push(item.sim.displayName);
      }
    }
  }

  pushRec(
    'consolidate-short-jobs',
    'Consolidate short jobs to eliminate whole-minute rounding waste',
    'GitHub bills every job in whole-minute increments. Merging short sequential jobs running on the same runner avoids paying for unused fractional minutes.',
    consolidateAffected,
    consolidateStandaloneSavings,
    'medium',
  );

  // 5. Dependency caching (~25% duration reduction -> only count real whole-minute billing drops!)
  let cacheStandaloneSavings = 0;
  let cachePostMigrationSavings = 0;
  const cacheAffected: string[] = [];

  for (let idx = 0; idx < analyzedJobs.length; idx += 1) {
    const item = analyzedJobs[idx];
    if (!item || !item.needsDepCache) continue;
    const { sim } = item;
    if (sim.runner.isSelfHosted || sim.durationSec <= 0) continue;

    const reducedDuration = sim.durationSec * 0.75;
    const savedMinsPerRun = Math.max(0, sim.billedMinutesPerRun - billedMinutes(reducedDuration));
    if (savedMinsPerRun > 0) {
      cacheAffected.push(sim.displayName);
      cacheStandaloneSavings += savedMinsPerRun * sim.runner.ratePerMinuteUsd * runsPerMonth;
      cachePostMigrationSavings +=
        savedMinsPerRun * (postMigrationRates[idx] ?? sim.runner.ratePerMinuteUsd) * runsPerMonth;
    }
  }

  pushRec(
    'add-dependency-cache',
    'Enable dependency caching on install steps',
    'Adding actions/cache or setup-* cache options trims install duration (~25%) and reduces billed whole minutes.',
    cacheAffected,
    cacheStandaloneSavings,
    'low',
  );

  // 6. Concurrency cancel-in-progress (~20% redundant run reduction)
  if (needsConcurrency && monthlyBilledUnrounded > 0) {
    const affected = analyzedJobs
      .filter((j) => !j.sim.isReusableWorkflowCall && !j.sim.runner.isSelfHosted)
      .map((j) => j.sim.displayName);
    pushRec(
      'add-concurrency',
      'Add concurrency with cancel-in-progress: true',
      'Cancelling superseded runs on active PRs/branches typically eliminates ~20% of redundant CI spend.',
      affected,
      monthlyBilledUnrounded * 0.2,
      'low',
    );
  }

  // Sort recommendations by highest savings descending, deterministic tie-break by id
  recommendations.sort((a, b) => {
    if (b.estimatedMonthlySavingsUsd !== a.estimatedMonthlySavingsUsd) {
      return b.estimatedMonthlySavingsUsd - a.estimatedMonthlySavingsUsd;
    }
    return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
  });

  // Compute non-double-counted combined optimizedMonthlyCostUsd:
  // Step A: post-migration monthly spend
  let combinedOptimized = 0;
  for (let idx = 0; idx < analyzedJobs.length; idx += 1) {
    const item = analyzedJobs[idx];
    if (!item) continue;
    const rate = postMigrationRates[idx] ?? item.sim.runner.ratePerMinuteUsd;
    combinedOptimized += rate * item.sim.monthlyBilledMinutes;
  }
  // Step B: subtract consolidation rounding savings at post-migration rates
  combinedOptimized = Math.max(0, combinedOptimized - consolidatePostMigrationSavings);
  // Step C: subtract cache whole-minute savings at post-migration rates
  combinedOptimized = Math.max(0, combinedOptimized - cachePostMigrationSavings);
  // Step D: apply 0.80 concurrency multiplier if add-concurrency applies
  if (needsConcurrency && combinedOptimized > 0) {
    combinedOptimized *= 0.8;
  }

  // Guarantee invariant: 0 <= optimizedMonthlyCostUsd <= monthlyBilledCostUsd
  const optimizedMonthlyCostUsd = Math.min(
    monthlyBilledCostUsd,
    Math.max(0, round2(combinedOptimized)),
  );
  const estimatedMonthlySavingsUsd = round2(
    Math.max(0, monthlyBilledCostUsd - optimizedMonthlyCostUsd),
  );
  const estimatedAnnualSavingsUsd = round2(estimatedMonthlySavingsUsd * 12);

  return {
    runsPerMonth,
    avgDurationSec,
    totalJobDefinitions,
    totalExpandedJobs: analyzedJobs.length,
    matrixTruncated,
    hasSelfHostedJobs,
    jobs: analyzedJobs.map((j) => j.sim),
    perRunRawExactCostUsd,
    perRunBilledCostUsd,
    perRunRoundingWasteUsd,
    monthlyBilledMinutes,
    monthlyRawExactCostUsd,
    monthlyBilledCostUsd,
    monthlyRoundingWasteUsd,
    roundingWastePercent,
    planComparisons,
    recommendations,
    optimizedMonthlyCostUsd,
    estimatedMonthlySavingsUsd,
    estimatedAnnualSavingsUsd,
    summary: {
      currentUsd: monthlyBilledCostUsd,
      optimizedUsd: optimizedMonthlyCostUsd,
      savingsUsd: estimatedMonthlySavingsUsd,
    },
  };
}

/**
 * Convenience alias for `simulateGhaCost`.
 */
export const estimateGhaMonthlyCost = simulateGhaCost;
