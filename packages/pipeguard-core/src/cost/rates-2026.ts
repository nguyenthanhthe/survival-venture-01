import type { RunnerRateInfo } from '../types.js';

export interface PlanAllowanceSpec {
  plan: 'free' | 'pro-team' | 'enterprise';
  label: string;
  includedAllowanceUsd: number;
  equivalentStandardLinuxMinutes: number;
}

/**
 * Verified November 2026 GitHub Actions hosted runner per-minute USD rates.
 */
export const GHA_RUNNER_RATES_2026 = Object.freeze({
  ubuntuSlim: 0.002,
  ubuntuStandardX64: 0.006,
  ubuntuStandardArm64: 0.005,
  windowsStandardX64: 0.01,
  windowsStandardArm64: 0.008,
  macosStandard: 0.062,
  macosLarge: 0.124,
  ubuntuX64Per4Cores: 0.012,
  ubuntuArm64Per4Cores: 0.01,
  ubuntuGpu4Core: 0.052,
  windowsX64Per4Cores: 0.02,
  selfHosted: 0,
  unknownFallback: 0.006,
});

/**
 * Verified November 2026 GitHub Actions monthly plan allowances.
 */
export const GHA_PLAN_ALLOWANCES_2026: readonly PlanAllowanceSpec[] = Object.freeze([
  Object.freeze({
    plan: 'free',
    label: 'GitHub Free',
    includedAllowanceUsd: 12,
    equivalentStandardLinuxMinutes: 2000,
  }),
  Object.freeze({
    plan: 'pro-team',
    label: 'GitHub Pro / Team',
    includedAllowanceUsd: 18,
    equivalentStandardLinuxMinutes: 3000,
  }),
  Object.freeze({
    plan: 'enterprise',
    label: 'GitHub Enterprise',
    includedAllowanceUsd: 300,
    equivalentStandardLinuxMinutes: 50000,
  }),
]);

const LARGER_CORES_RE = /(?:^|[-_])(4|8|16|32|64)[-_]?cores?(?:$|[-_])/i;

/**
 * Resolves a single runner label (or label list from `runs-on`) to its verified
 * November 2026 per-minute USD rate, OS, architecture, and vCPU count.
 */
export function resolveRunnerRate(labelsInput: string | readonly string[]): RunnerRateInfo {
  const labels = Array.isArray(labelsInput)
    ? labelsInput.map((l) => String(l).trim()).filter((l) => l.length > 0)
    : [String(labelsInput).trim()].filter((l) => l.length > 0);

  if (labels.length === 0) {
    return {
      matchedPattern: 'unknown-fallback',
      os: 'unknown',
      arch: 'unknown',
      vcpu: 2,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.unknownFallback,
      isSelfHosted: false,
      isEstimatedFallback: true,
    };
  }

  const lowerLabels = labels.map((l) => l.toLowerCase());

  // Self-hosted takes precedence over OS/arch hint labels like ['self-hosted', 'linux', 'x64']
  if (lowerLabels.some((l) => l === 'self-hosted' || l.includes('self-hosted'))) {
    return {
      matchedPattern: 'self-hosted',
      os: 'self-hosted',
      arch: lowerLabels.some((l) => l.includes('arm'))
        ? 'arm64'
        : lowerLabels.some((l) => l.includes('x64'))
          ? 'x64'
          : 'unknown',
      vcpu: 0,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.selfHosted,
      isSelfHosted: true,
      isEstimatedFallback: false,
    };
  }

  const combined = lowerLabels.join(' ');
  const isArm = /(?:^|[-_\s])arm(?:64)?(?:$|[-_\s])/.test(combined);
  let cores: number | undefined;
  for (const lbl of lowerLabels) {
    const coreMatch = LARGER_CORES_RE.exec(lbl);
    if (coreMatch?.[1] !== undefined) {
      cores = Number.parseInt(coreMatch[1], 10);
      break;
    }
  }

  // 1. ubuntu-slim
  if (lowerLabels.some((l) => l === 'ubuntu-slim' || l.startsWith('ubuntu-slim-'))) {
    return {
      matchedPattern: 'ubuntu-slim',
      os: 'linux',
      arch: 'x64',
      vcpu: 1,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.ubuntuSlim,
      isSelfHosted: false,
      isEstimatedFallback: false,
    };
  }

  // 2. macOS runners
  const macLabel = lowerLabels.find((l) => l.startsWith('macos-') || l === 'macos');
  if (macLabel !== undefined) {
    const isIntel = lowerLabels.some(
      (l) => l.includes('intel') || l === 'x64' || l.includes('-x64'),
    );
    const isLarge = lowerLabels.some(
      (l) => l.includes('xlarge') || l.includes('-large') || l === 'large',
    );
    if (isLarge) {
      return {
        matchedPattern: 'macos-*-large/xlarge',
        os: 'macos',
        arch: isIntel ? 'x64' : 'arm64',
        vcpu: 12,
        ratePerMinuteUsd: GHA_RUNNER_RATES_2026.macosLarge,
        isSelfHosted: false,
        isEstimatedFallback: false,
      };
    }
    return {
      matchedPattern: 'macos-standard',
      os: 'macos',
      arch: isIntel ? 'x64' : 'arm64',
      vcpu: isIntel ? 3 : 4,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.macosStandard,
      isSelfHosted: false,
      isEstimatedFallback: false,
    };
  }

  // 3. Windows runners
  const winLabel = lowerLabels.find((l) => l.startsWith('windows-') || l === 'windows');
  if (winLabel !== undefined) {
    if (cores !== undefined && (cores === 4 || cores === 8 || cores === 16 || cores === 32)) {
      const rate = Number(((cores / 4) * GHA_RUNNER_RATES_2026.windowsX64Per4Cores).toFixed(4));
      return {
        matchedPattern: `windows-${cores}-cores`,
        os: 'windows',
        arch: isArm ? 'arm64' : 'x64',
        vcpu: cores,
        ratePerMinuteUsd: rate,
        isSelfHosted: false,
        isEstimatedFallback: false,
      };
    }
    if (isArm) {
      return {
        matchedPattern: 'windows-arm64',
        os: 'windows',
        arch: 'arm64',
        vcpu: 2,
        ratePerMinuteUsd: GHA_RUNNER_RATES_2026.windowsStandardArm64,
        isSelfHosted: false,
        isEstimatedFallback: false,
      };
    }
    return {
      matchedPattern: 'windows-standard',
      os: 'windows',
      arch: 'x64',
      vcpu: 2,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.windowsStandardX64,
      isSelfHosted: false,
      isEstimatedFallback: false,
    };
  }

  // 4. Ubuntu / Linux runners (check GPU runners before CPU-only larger runners)
  const isGpu = lowerLabels.some(
    (l) => l.includes('gpu') || l.includes('nvidia') || /(?:^|[-_])t4(?:$|[-_])/.test(l),
  );
  if (isGpu) {
    return {
      matchedPattern: 'ubuntu-gpu-4-core',
      os: 'linux',
      arch: 'x64',
      vcpu: 4,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.ubuntuGpu4Core,
      isSelfHosted: false,
      isEstimatedFallback: false,
    };
  }

  const linuxLabel = lowerLabels.find(
    (l) => l.startsWith('ubuntu-') || l === 'ubuntu' || l.startsWith('linux-') || l === 'linux',
  );
  if (linuxLabel !== undefined) {
    if (cores !== undefined) {
      if (isArm && (cores === 4 || cores === 8 || cores === 16)) {
        const rate = Number(((cores / 4) * GHA_RUNNER_RATES_2026.ubuntuArm64Per4Cores).toFixed(4));
        return {
          matchedPattern: `ubuntu-arm-${cores}-cores`,
          os: 'linux',
          arch: 'arm64',
          vcpu: cores,
          ratePerMinuteUsd: rate,
          isSelfHosted: false,
          isEstimatedFallback: false,
        };
      }
      if (!isArm && (cores === 4 || cores === 8 || cores === 16 || cores === 32 || cores === 64)) {
        const rate = Number(((cores / 4) * GHA_RUNNER_RATES_2026.ubuntuX64Per4Cores).toFixed(4));
        return {
          matchedPattern: `ubuntu-${cores}-cores`,
          os: 'linux',
          arch: 'x64',
          vcpu: cores,
          ratePerMinuteUsd: rate,
          isSelfHosted: false,
          isEstimatedFallback: false,
        };
      }
    }

    if (isArm) {
      return {
        matchedPattern: 'ubuntu-arm64',
        os: 'linux',
        arch: 'arm64',
        vcpu: 2,
        ratePerMinuteUsd: GHA_RUNNER_RATES_2026.ubuntuStandardArm64,
        isSelfHosted: false,
        isEstimatedFallback: false,
      };
    }

    return {
      matchedPattern: 'ubuntu-standard',
      os: 'linux',
      arch: 'x64',
      vcpu: 2,
      ratePerMinuteUsd: GHA_RUNNER_RATES_2026.ubuntuStandardX64,
      isSelfHosted: false,
      isEstimatedFallback: false,
    };
  }

  // 5. Fallback for custom or unresolved dynamic runner label
  return {
    matchedPattern: 'unknown-fallback',
    os: 'unknown',
    arch: 'unknown',
    vcpu: 2,
    ratePerMinuteUsd: GHA_RUNNER_RATES_2026.unknownFallback,
    isSelfHosted: false,
    isEstimatedFallback: true,
  };
}
