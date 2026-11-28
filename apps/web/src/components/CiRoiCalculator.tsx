import React, { useMemo, useState } from 'react';
import { GHA_RUNNER_RATES_2026 } from '@suite/pipeguard-core';

type RunnerProfileId = 'ubuntu-x64' | 'ubuntu-4core' | 'windows-x64' | 'macos-std';

interface RunnerProfile {
  id: RunnerProfileId;
  label: string;
  ratePerMin: number;
  armRatePerMin: number | null;
  armLabel: string | null;
}

const RUNNER_PROFILES: readonly RunnerProfile[] = [
  {
    id: 'ubuntu-x64',
    label: 'Linux x64 Standard (ubuntu-latest · $0.006/min)',
    ratePerMin: GHA_RUNNER_RATES_2026.ubuntuStandardX64,
    armRatePerMin: GHA_RUNNER_RATES_2026.ubuntuStandardArm64,
    armLabel: 'ubuntu-24.04-arm ($0.005/min · -17%)',
  },
  {
    id: 'ubuntu-4core',
    label: 'Linux x64 4-Core Larger ($0.012/min)',
    ratePerMin: GHA_RUNNER_RATES_2026.ubuntuX64Per4Cores,
    armRatePerMin: GHA_RUNNER_RATES_2026.ubuntuArm64Per4Cores,
    armLabel: 'Linux ARM64 4-Core ($0.010/min · -17%)',
  },
  {
    id: 'windows-x64',
    label: 'Windows x64 Standard (windows-latest · $0.010/min)',
    ratePerMin: GHA_RUNNER_RATES_2026.windowsStandardX64,
    armRatePerMin: GHA_RUNNER_RATES_2026.windowsStandardArm64,
    armLabel: 'Windows ARM64 ($0.008/min · -20%)',
  },
  {
    id: 'macos-std',
    label: 'macOS Standard (macos-latest · $0.062/min)',
    ratePerMin: GHA_RUNNER_RATES_2026.macosStandard,
    armRatePerMin: null,
    armLabel: null,
  },
];

function formatPayback(days: number | null): string {
  if (days === null) return '—';
  if (days <= 1) return '< 1 day';
  if (days <= 60) return `${days} days`;
  const months = (days / 30).toFixed(1);
  return `${months} months`;
}

export function CiRoiCalculator() {
  const [profileId, setProfileId] = useState<RunnerProfileId>('ubuntu-x64');
  const [monthlyRuns, setMonthlyRuns] = useState(3000);
  const [durationSec, setDurationSec] = useState(200);
  const [enableArm, setEnableArm] = useState(true);
  const [enableCache, setEnableCache] = useState(true);
  const [enableConcurrency, setEnableConcurrency] = useState(true);

  const profile = RUNNER_PROFILES.find((p) => p.id === profileId) ?? RUNNER_PROFILES[0]!;

  const calc = useMemo(() => {
    const safeRuns = Math.max(0, monthlyRuns);
    const safeSec = Math.max(10, durationSec);
    const billedMin = Math.max(1, Math.ceil(safeSec / 60));
    const actualMin = safeSec / 60;

    const currentMonthlyUsd = safeRuns * billedMin * profile.ratePerMin;
    const roundingWasteMonthlyUsd = safeRuns * (billedMin - actualMin) * profile.ratePerMin;

    const optRate =
      enableArm && profile.armRatePerMin !== null ? profile.armRatePerMin : profile.ratePerMin;
    const optSec = enableCache ? safeSec * 0.75 : safeSec;
    const optBilledMin = Math.max(1, Math.ceil(optSec / 60));
    const optRuns = enableConcurrency ? Math.round(safeRuns * 0.8) : safeRuns;

    const optimizedMonthlyUsd = optRuns * optBilledMin * optRate;
    const monthlySavingsUsd = Math.max(0, currentMonthlyUsd - optimizedMonthlyUsd);
    const annualSavingsUsd = monthlySavingsUsd * 12;

    const paybackProDays =
      annualSavingsUsd > 0 ? Math.max(1, Math.ceil((39 / annualSavingsUsd) * 365)) : null;
    const paybackSuiteTeamDays =
      annualSavingsUsd > 0 ? Math.max(1, Math.ceil((149 / annualSavingsUsd) * 365)) : null;

    return {
      billedMin,
      currentMonthlyUsd,
      currentAnnualUsd: currentMonthlyUsd * 12,
      roundingWasteMonthlyUsd,
      optimizedMonthlyUsd,
      monthlySavingsUsd,
      annualSavingsUsd,
      paybackProDays,
      paybackSuiteTeamDays,
    };
  }, [profile, monthlyRuns, durationSec, enableArm, enableCache, enableConcurrency]);

  return (
    <section
      data-testid="ci-roi-calculator"
      className="rounded-xl border border-cyan-800/50 bg-slate-900/75 p-5 sm:p-6 space-y-5"
    >
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="space-y-1">
          <span className="inline-flex items-center px-2 py-0.5 rounded-full text-[11px] font-semibold bg-cyan-950 text-cyan-300 border border-cyan-700/50">
            2026 GitHub Actions FinOps ROI Estimator
          </span>
          <h2 className="text-lg sm:text-xl font-bold text-white">
            Calculate How Fast PipeGuard Pays for Itself
          </h2>
          <p className="text-xs text-slate-400 max-w-2xl">
            Models verified November 2026 GitHub-hosted runner pricing and whole-minute billing rounding
            (100% client-side). Compare projected CI savings against one-time perpetual licensing.
          </p>
        </div>
        {calc.annualSavingsUsd > 0 && (
          <div className="rounded-lg border border-emerald-600/50 bg-emerald-950/60 px-3.5 py-2 text-right">
            <div className="text-[11px] text-emerald-300 font-medium">Projected Annual Savings</div>
            <div
              data-testid="roi-annual-savings"
              className="text-xl font-extrabold font-mono text-emerald-200"
            >
              ${calc.annualSavingsUsd.toFixed(0)}/yr
            </div>
          </div>
        )}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="space-y-4">
          <div>
            <label htmlFor="roi-runner-select" className="block text-xs font-medium text-slate-300 mb-1">
              Primary Runner Class (Nov 2026 Rates)
            </label>
            <select
              id="roi-runner-select"
              value={profileId}
              onChange={(e) => setProfileId(e.target.value as RunnerProfileId)}
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100"
            >
              {RUNNER_PROFILES.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.label}
                </option>
              ))}
            </select>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div>
              <div className="flex items-center justify-between text-xs mb-1">
                <label htmlFor="roi-runs-range" className="text-slate-300 font-medium">
                  Workflow Runs / Month
                </label>
                <span className="font-mono text-cyan-300 font-semibold">
                  {monthlyRuns.toLocaleString()}
                </span>
              </div>
              <input
                id="roi-runs-range"
                type="range"
                min={200}
                max={20000}
                step={200}
                value={monthlyRuns}
                onChange={(e) => setMonthlyRuns(Number(e.target.value))}
                className="w-full accent-cyan-500"
              />
            </div>

            <div>
              <div className="flex items-center justify-between text-xs mb-1">
                <label htmlFor="roi-duration-range" className="text-slate-300 font-medium">
                  Avg Job Runtime
                </label>
                <span className="font-mono text-cyan-300 font-semibold">
                  {durationSec}s (billed {calc.billedMin}m)
                </span>
              </div>
              <input
                id="roi-duration-range"
                type="range"
                min={30}
                max={1800}
                step={10}
                value={durationSec}
                onChange={(e) => setDurationSec(Number(e.target.value))}
                className="w-full accent-cyan-500"
              />
            </div>
          </div>

          <div className="space-y-2 pt-1">
            <div className="text-xs font-medium text-slate-300">
              PipeGuard Auto-Fixable Optimizations
            </div>
            <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableArm && profile.armRatePerMin !== null}
                disabled={profile.armRatePerMin === null}
                onChange={(e) => setEnableArm(e.target.checked)}
                className="rounded border-slate-600"
              />
              <span>
                {profile.armLabel
                  ? `Migrate to ${profile.armLabel}`
                  : 'ARM64 runner migration (macOS already Apple Silicon)'}
              </span>
            </label>
            <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableCache}
                onChange={(e) => setEnableCache(e.target.checked)}
                className="rounded border-slate-600"
              />
              <span>Add dependency caching (PG-GHA-027 · est. -25% job runtime)</span>
            </label>
            <label className="flex items-center gap-2 text-xs text-slate-200 cursor-pointer">
              <input
                type="checkbox"
                checked={enableConcurrency}
                onChange={(e) => setEnableConcurrency(e.target.checked)}
                className="rounded border-slate-600"
              />
              <span>Cancel superseded PR runs with concurrency groups (-20% wasted runs)</span>
            </label>
          </div>
        </div>

        <div className="rounded-xl border border-slate-800 bg-slate-950/90 p-4 flex flex-col justify-between space-y-3 text-xs">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Current Est. Monthly CI Spend</span>
              <span className="font-mono font-bold text-white">
                ${calc.currentMonthlyUsd.toFixed(2)}/mo
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Whole-Minute Billing Rounding Waste</span>
              <span className="font-mono font-semibold text-amber-300">
                ${calc.roundingWasteMonthlyUsd.toFixed(2)}/mo
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Optimized Monthly CI Spend</span>
              <span className="font-mono font-bold text-cyan-300">
                ${calc.optimizedMonthlyUsd.toFixed(2)}/mo
              </span>
            </div>
            <div className="flex items-center justify-between pt-2 border-t border-slate-800">
              <span className="text-slate-200 font-semibold">Estimated Monthly Savings</span>
              <span className="font-mono font-extrabold text-emerald-300">
                ${calc.monthlySavingsUsd.toFixed(2)}/mo (${calc.annualSavingsUsd.toFixed(0)}/yr)
              </span>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-2.5 pt-2 border-t border-slate-800">
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
              <div className="text-[11px] text-slate-400">PipeGuard Pro ($39 once)</div>
              <div className="text-sm font-bold text-emerald-300 mt-0.5">
                Payback: {formatPayback(calc.paybackProDays)}
              </div>
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5">
              <div className="text-[11px] text-slate-400">Suite Team 10 Seats ($149 once)</div>
              <div className="text-sm font-bold text-cyan-300 mt-0.5">
                Payback: {formatPayback(calc.paybackSuiteTeamDays)}
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
}
