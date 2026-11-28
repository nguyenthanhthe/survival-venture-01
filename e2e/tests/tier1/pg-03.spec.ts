import type { Locator } from '@playwright/test';
import {
  TEST_IDS,
  expect,
  gotoRoute,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import type { AuditFindingContract } from '../../helpers/cli';
import {
  PG_GHA_COST_ONLY_MATRIX,
  PG_GHA_SINGLE_LINUX,
  computeGha2026MonthlyCost,
} from '../../helpers/data-fixtures';

function findingPrimaryText(f: AuditFindingContract): string {
  return `${f.id} ${f.title} ${f.message}`;
}

function parseUsd(raw: string): number {
  const trimmed = raw.trim();
  if (/\b(?:NaN|Infinity)\b/i.test(trimmed)) {
    throw new Error(`Invalid numeric display (NaN/Infinity) in "${raw}"`);
  }
  const cleaned = trimmed.replace(/,/g, '');
  const dollarMatch = /\$\s*(-?\d+(?:\.\d+)?)/.exec(cleaned);
  const usdMatch = /(-?\d+(?:\.\d+)?)\s*USD\b/i.exec(cleaned);
  const numStr = dollarMatch?.[1] ?? usdMatch?.[1];
  if (numStr === undefined) {
    throw new Error(`No USD currency value found in "${raw}"`);
  }
  const value = Number(numStr);
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value parsed from "${raw}"`);
  }
  return value;
}

async function pollUsdCloseTo(
  locator: Locator,
  expected: number,
  tolerance = 0.02,
): Promise<number> {
  let latest = Number.NaN;
  await expect
    .poll(
      async () => {
        const text = await locator.innerText();
        try {
          latest = parseUsd(text);
          return Math.abs(latest - expected) <= tolerance;
        } catch {
          return false;
        }
      },
      {
        timeout: 10_000,
        message: `Expected USD value within ±$${tolerance.toFixed(2)} of $${expected.toFixed(2)}`,
      },
    )
    .toBe(true);
  return latest;
}

function extractCostNumbersFromJson(node: unknown, out: number[]): void {
  if (!node || typeof node !== 'object') {
    return;
  }
  if (Array.isArray(node)) {
    for (const item of node) {
      extractCostNumbersFromJson(item, out);
    }
    return;
  }
  for (const [key, val] of Object.entries(node as Record<string, unknown>)) {
    if (
      typeof val === 'number' &&
      Number.isFinite(val) &&
      /cost|usd|monthly|billed|spend|total/i.test(key)
    ) {
      out.push(val);
    } else if (val && typeof val === 'object') {
      extractCostNumbersFromJson(val, out);
    }
  }
}

function extractUsdMatchesFromText(text: string): number[] {
  const results: number[] = [];
  const rx = /\$\s*([0-9][0-9,]*(?:\.[0-9]+)?)/g;
  let match: RegExpExecArray | null = rx.exec(text);
  while (match !== null) {
    const rawNum = match[1];
    if (rawNum !== undefined) {
      const n = Number(rawNum.replace(/,/g, ''));
      if (Number.isFinite(n)) {
        results.push(n);
      }
    }
    match = rx.exec(text);
  }
  return results;
}

function makeSingleRunnerGha(runnerLabel: string): string {
  return [
    `name: Single ${runnerLabel} Job`,
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'concurrency:',
    '  group: ${{ github.workflow }}-${{ github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  build:',
    `    runs-on: ${runnerLabel}`,
    '    timeout-minutes: 15',
    '    steps:',
    '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
    '        with:',
    '          persist-credentials: false',
    '      - run: echo "clean"',
  ].join('\n');
}

const GHA_MATRIX_3X2_LINUX = [
  'name: 3x2 Linux Matrix',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  test:',
  '    runs-on: ubuntu-latest',
  '    timeout-minutes: 15',
  '    strategy:',
  '      matrix:',
  '        node: [18, 20, 22]',
  '        shard: [1, 2]',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "matrix"',
].join('\n');

test.describe('PG-03 Tier 1 — GitHub Actions 2026 Cost & Whole-Minute Rounding Simulator', () => {
  test('[PG-03] T1-1 Calculates Nov 2026 Linux x64 ($0.006/min) cost & rounding waste (1000 runs x 65s => $12.00 billed, $5.50 waste)', async ({
    page,
  }) => {
    const expected = computeGha2026MonthlyCost(['linux-x64'], 1000, 65);
    expect(expected.billedMonthlyUsd).toBeCloseTo(12.0, 2);
    expect(expected.roundingWasteUsd).toBeCloseTo(5.5, 2);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();

    await pgInput.fill(PG_GHA_SINGLE_LINUX);
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    const billed = await pollUsdCloseTo(
      page.getByTestId(TEST_IDS.pgMonthlyCost),
      expected.billedMonthlyUsd,
      0.02,
    );
    const waste = await pollUsdCloseTo(
      page.getByTestId(TEST_IDS.pgRoundingWaste),
      expected.roundingWasteUsd,
      0.02,
    );
    expect(Math.abs(billed - 12.0)).toBeLessThanOrEqual(0.02);
    expect(Math.abs(waste - 5.5)).toBeLessThanOrEqual(0.02);

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('linux.yml', PG_GHA_SINGLE_LINUX);

      const jsonRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(jsonRes.exitCode, `CLI JSON stderr: ${jsonRes.stderr}`).toBe(0);
      parseCliFindingsJson(jsonRes.stdout);

      const textRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--format',
        'text',
        '--fail-on',
        'none',
      ]);
      expect(textRes.exitCode, `CLI text stderr: ${textRes.stderr}`).toBe(0);

      const candidates: number[] = [];
      extractCostNumbersFromJson(JSON.parse(jsonRes.stdout) as unknown, candidates);
      candidates.push(...extractUsdMatchesFromText(textRes.stdout));
      expect(
        candidates.some((v) => Math.abs(v - expected.billedMonthlyUsd) <= 0.02),
        `Expected CLI output to report $${expected.billedMonthlyUsd.toFixed(2)} ±$0.02; candidates=${JSON.stringify(candidates)}`,
      ).toBe(true);
    });
  });

  test('[PG-03] T1-2 Calculates Nov 2026 macOS ($0.062/min), Windows ($0.010/min), and Linux ARM64 ($0.005/min) runner rates', async ({
    page,
  }) => {
    const expMac = computeGha2026MonthlyCost(['macos'], 1000, 65);
    const expWin = computeGha2026MonthlyCost(['windows'], 1000, 65);
    const expArm = computeGha2026MonthlyCost(['linux-arm64'], 1000, 65);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const runsInput = page.getByTestId(TEST_IDS.pgRunsInput);
    const durationInput = page.getByTestId(TEST_IDS.pgDurationInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);

    await expect(pgInput).toBeVisible();
    await runsInput.fill('1000');
    await durationInput.fill('65');

    await pgInput.fill(makeSingleRunnerGha('macos-latest'));
    const macCost = await pollUsdCloseTo(monthlyCost, expMac.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, expMac.roundingWasteUsd, 0.02);

    await pgInput.fill(makeSingleRunnerGha('windows-latest'));
    const winCost = await pollUsdCloseTo(monthlyCost, expWin.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, expWin.roundingWasteUsd, 0.02);

    await pgInput.fill(makeSingleRunnerGha('ubuntu-24.04-arm'));
    const armCost = await pollUsdCloseTo(monthlyCost, expArm.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, expArm.roundingWasteUsd, 0.02);

    expect(macCost).toBeGreaterThan(winCost);
    expect(winCost).toBeGreaterThan(armCost);
  });

  test('[PG-03] T1-3 Expands strategy.matrix combinations (3 x 2 = 6 jobs) multiplying monthly billed spend 6x', async ({
    page,
  }) => {
    const expSingle = computeGha2026MonthlyCost(['linux-x64'], 1000, 65);
    const expMatrix = computeGha2026MonthlyCost(
      ['linux-x64', 'linux-x64', 'linux-x64', 'linux-x64', 'linux-x64', 'linux-x64'],
      1000,
      65,
    );

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);

    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    await pgInput.fill(PG_GHA_SINGLE_LINUX);
    const baseCost = await pollUsdCloseTo(monthlyCost, expSingle.billedMonthlyUsd, 0.02);

    await pgInput.fill(GHA_MATRIX_3X2_LINUX);
    const matrixCost = await pollUsdCloseTo(monthlyCost, expMatrix.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, expMatrix.roundingWasteUsd, 0.02);

    expect(Math.abs(matrixCost / baseCost - 6)).toBeLessThan(0.02);
  });

  test('[PG-03] T1-4 Flags missing concurrency/timeout-minutes and computes concrete positive $ savings/mo in pg-savings-estimate', async ({
    page,
  }) => {
    const exp8Leg = computeGha2026MonthlyCost(
      [
        'linux-x64',
        'linux-x64',
        'linux-arm64',
        'linux-arm64',
        'windows',
        'windows',
        'macos',
        'macos',
      ],
      500,
      65,
    );
    expect(exp8Leg.billedMonthlyUsd).toBeCloseTo(166.0, 2);

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('matrix-cost.yml', PG_GHA_COST_ONLY_MATRIX);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '500',
        '--avg-seconds',
        '65',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `CLI stderr: ${res.stderr}`).toBe(0);

      const findings = parseCliFindingsJson(res.stdout);
      expect(
        findings.some((f) => /concurrency|cancel-in-progress/i.test(findingPrimaryText(f))),
        'Expected missing concurrency finding',
      ).toBe(true);
      expect(
        findings.some((f) => /timeout-minutes|timeout/i.test(findingPrimaryText(f))),
        'Expected missing timeout-minutes finding',
      ).toBe(true);
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_COST_ONLY_MATRIX);
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('500');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    await pollUsdCloseTo(page.getByTestId(TEST_IDS.pgMonthlyCost), exp8Leg.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(page.getByTestId(TEST_IDS.pgRoundingWaste), exp8Leg.roundingWasteUsd, 0.02);

    let savingsUsd = Number.NaN;
    await expect
      .poll(
        async () => {
          const text = await page.getByTestId(TEST_IDS.pgSavingsEstimate).innerText();
          try {
            savingsUsd = parseUsd(text);
            return savingsUsd > 0 && savingsUsd <= exp8Leg.billedMonthlyUsd;
          } catch {
            return false;
          }
        },
        { timeout: 10_000, message: 'Expected positive USD savings estimate <= monthly billed cost' },
      )
      .toBe(true);
    expect(savingsUsd).toBeGreaterThan(0);
    expect(savingsUsd).toBeLessThanOrEqual(exp8Leg.billedMonthlyUsd);

    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(/concurrency/i);
    await expect(list).toContainText(/timeout/i);
  });

  test('[PG-03] T1-5 Live edits to pg-runs-input and pg-duration-input proportionally recalculate pg-monthly-cost', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const runsInput = page.getByTestId(TEST_IDS.pgRunsInput);
    const durationInput = page.getByTestId(TEST_IDS.pgDurationInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_SINGLE_LINUX);

    // 500 runs x 65s (2 billed min) => $6.00 billed, $2.75 waste
    await runsInput.fill('500');
    await durationInput.fill('65');
    const cost500 = await pollUsdCloseTo(monthlyCost, 6.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 2.75, 0.02);

    // 1000 runs x 65s (2 billed min) => $12.00 billed, $5.50 waste (exact 2x)
    await runsInput.fill('1000');
    const cost1000 = await pollUsdCloseTo(monthlyCost, 12.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 5.5, 0.02);
    expect(Math.abs(cost1000 / cost500 - 2)).toBeLessThan(0.02);

    // 1000 runs x 125s (3 billed min) => $18.00 billed, $5.50 waste (exact 1.5x of 1000x65s)
    await durationInput.fill('125');
    const cost125s = await pollUsdCloseTo(monthlyCost, 18.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 5.5, 0.02);
    expect(Math.abs(cost125s / cost1000 - 1.5)).toBeLessThan(0.02);
  });
});
