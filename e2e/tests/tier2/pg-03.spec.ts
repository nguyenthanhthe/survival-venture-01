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
import {
  PG_GHA_SINGLE_LINUX,
  computeGha2026MonthlyCost,
} from '../../helpers/data-fixtures';

function tryParseUsd(raw: string): number | null {
  const trimmed = raw.trim();
  if (/\b(?:NaN|Infinity)\b/i.test(trimmed)) {
    return Number.NaN;
  }
  const cleaned = trimmed.replace(/,/g, '');
  const dollarMatch = /(-?)\s*\$\s*(-?\d+(?:\.\d+)?)/.exec(cleaned);
  if (dollarMatch && dollarMatch[2] !== undefined) {
    const sign = dollarMatch[1] === '-' || dollarMatch[2].startsWith('-') ? -1 : 1;
    return sign * Math.abs(Number(dollarMatch[2]));
  }
  const usdMatch = /(-?\d+(?:\.\d+)?)\s*USD\b/i.exec(cleaned);
  if (usdMatch) {
    return Number(usdMatch[1]);
  }
  return null;
}

function parseUsd(raw: string): number {
  const trimmed = raw.trim();
  if (/\b(?:NaN|Infinity)\b/i.test(trimmed)) {
    throw new Error(`Invalid numeric display (NaN/Infinity) in "${raw}"`);
  }
  const value = tryParseUsd(trimmed);
  if (value === null) {
    throw new Error(`No USD currency value found in "${raw}"`);
  }
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value parsed from "${raw}"`);
  }
  return value;
}

function isCleanNonNegativeOrRejectedDisplay(raw: string): boolean {
  const trimmed = raw.trim();
  if (/\b(?:NaN|Infinity)\b/i.test(trimmed)) {
    return false;
  }
  const parsed = tryParseUsd(trimmed);
  if (parsed !== null) {
    return Number.isFinite(parsed) && parsed >= 0;
  }
  // Clean non-numeric rejection or empty placeholder (e.g., "—", "-", "N/A", "Invalid", or "")
  return !/-\s*\d/.test(trimmed);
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

const GHA_SINGLE_MACOS = [
  'name: Single macOS Job',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  macos-build:',
  '    runs-on: macos-latest',
  '    timeout-minutes: 15',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "macos"',
].join('\n');

const GHA_SELF_HOSTED = [
  'name: Self-Hosted Runners CI',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  bare-metal:',
  '    runs-on: self-hosted',
  '    timeout-minutes: 15',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "self-hosted scalar"',
  '  linux-fleet:',
  '    runs-on: [self-hosted, linux, x64]',
  '    timeout-minutes: 15',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "self-hosted array"',
].join('\n');

const GHA_MATRIX_EXCLUDE_INCLUDE = [
  'name: Dynamic Matrix Exclude Include',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions:',
  '  contents: read',
  'concurrency:',
  '  group: ${{ github.workflow }}-${{ github.ref }}',
  '  cancel-in-progress: true',
  'jobs:',
  '  cross-os:',
  '    strategy:',
  '      matrix:',
  '        os: [ubuntu-latest, macos-latest]',
  '        node: [20, 22]',
  '        exclude:',
  '          - os: macos-latest',
  '            node: 20',
  '        include:',
  '          - os: windows-latest',
  '            node: 22',
  '    runs-on: ${{ matrix.os }}',
  '    timeout-minutes: 15',
  '    steps:',
  '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
  '      - run: echo "cross-os"',
].join('\n');

test.describe('PG-03 Tier 2 — CI Cost Rounding Boundaries, Edge Inputs, Self-Hosted & Matrix Exclusions', () => {
  test('[PG-03] T2-1 Exact 60s vs 61s whole-minute rounding boundary ($0.00 waste at 60s vs $5.90 Linux waste at 61s for 1000 runs)', async ({
    page,
  }) => {
    const linux60 = computeGha2026MonthlyCost(['linux-x64'], 1000, 60);
    const linux61 = computeGha2026MonthlyCost(['linux-x64'], 1000, 61);
    const mac60 = computeGha2026MonthlyCost(['macos'], 1000, 60);
    const mac61 = computeGha2026MonthlyCost(['macos'], 1000, 61);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const runsInput = page.getByTestId(TEST_IDS.pgRunsInput);
    const durationInput = page.getByTestId(TEST_IDS.pgDurationInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_SINGLE_LINUX);
    await runsInput.fill('1000');

    // Exact 60s Linux: 1 billed min -> $6.00 billed, $0.00 waste
    await durationInput.fill('60');
    const cost60 = await pollUsdCloseTo(monthlyCost, linux60.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, 0.0, 0.01);

    // Exact 61s Linux: jumps to 2 billed min -> $12.00 billed, $5.90 waste
    await durationInput.fill('61');
    const cost61 = await pollUsdCloseTo(monthlyCost, linux61.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, linux61.roundingWasteUsd, 0.02);
    expect(Math.abs(cost61 / cost60 - 2)).toBeLessThan(0.02);

    // Exact 60s vs 61s macOS: $62.00/$0.00 -> $124.00/$60.97
    await pgInput.fill(GHA_SINGLE_MACOS);
    await durationInput.fill('60');
    await pollUsdCloseTo(monthlyCost, mac60.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, 0.0, 0.01);

    await durationInput.fill('61');
    await pollUsdCloseTo(monthlyCost, mac61.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, mac61.roundingWasteUsd, 0.02);
  });

  test('[PG-03] T2-2 Zero runs/month (0) and 1-second duration produce $0.00 and 1-minute billing with zero NaN/Infinity', async ({
    page,
  }) => {
    const exp1s = computeGha2026MonthlyCost(['linux-x64'], 1000, 1);
    expect(exp1s.billedMonthlyUsd).toBeCloseTo(6.0, 2);
    expect(exp1s.roundingWasteUsd).toBeCloseTo(5.9, 2);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const runsInput = page.getByTestId(TEST_IDS.pgRunsInput);
    const durationInput = page.getByTestId(TEST_IDS.pgDurationInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);
    const savingsEstimate = page.getByTestId(TEST_IDS.pgSavingsEstimate);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_SINGLE_LINUX);

    // 1000 runs x 1s FIRST => Math.ceil(1/60) === 1 min => $6.00 billed, $5.90 waste
    await runsInput.fill('1000');
    await durationInput.fill('1');
    await pollUsdCloseTo(monthlyCost, exp1s.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(roundingWaste, exp1s.roundingWasteUsd, 0.02);

    // 0 runs/month AFTER positive baseline => active downward transition to $0.00 billed, $0.00 waste
    await runsInput.fill('0');
    await durationInput.fill('65');
    await pollUsdCloseTo(monthlyCost, 0.0, 0.01);
    await pollUsdCloseTo(roundingWaste, 0.0, 0.01);
    await expect(monthlyCost).not.toContainText(/NaN|Infinity/i);
    await expect(roundingWaste).not.toContainText(/NaN|Infinity/i);
    await expect(savingsEstimate).not.toContainText(/NaN|Infinity/i);

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('zero-runs.yml', PG_GHA_SINGLE_LINUX);
      const res = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '0',
        '--avg-seconds',
        '65',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(res.exitCode, `Zero runs CLI stderr: ${res.stderr}`).toBe(0);
      parseCliFindingsJson(res.stdout);
      expect(res.stdout).not.toMatch(/\b(?:NaN|Infinity)\b/i);
    });
  });

  test('[PG-03] T2-3 Negative or non-numeric CLI --runs-per-month / --avg-seconds exits code 2; Web rejects/clamps without NaN', async ({
    page,
    pageErrors,
  }) => {
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('wf.yml', PG_GHA_SINGLE_LINUX);
      const invalidCases: ReadonlyArray<readonly string[]> = [
        ['audit', wfPath, '--runs-per-month', '-5', '--avg-seconds', '65'],
        ['audit', wfPath, '--runs-per-month', 'abc', '--avg-seconds', '65'],
        ['audit', wfPath, '--runs-per-month', '100', '--avg-seconds', '-10'],
        ['audit', wfPath, '--runs-per-month', '100', '--avg-seconds', 'nope'],
      ];

      for (const args of invalidCases) {
        const res = await runPipeguard(args);
        expect(res.timedOut).toBe(false);
        expect(
          res.exitCode,
          `Expected exit 2 for args ${JSON.stringify(args)} (stdout=${res.stdout}, stderr=${res.stderr})`,
        ).toBe(2);
        expect(res.stderr.trim().length).toBeGreaterThan(0);
      }
    });

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const runsInput = page.getByTestId(TEST_IDS.pgRunsInput);
    const durationInput = page.getByTestId(TEST_IDS.pgDurationInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);

    await expect(pgInput).toBeVisible();
    await pgInput.fill(PG_GHA_SINGLE_LINUX);

    // Establish live positive baseline ($12.00 billed / $5.50 waste) before feeding negative inputs
    await runsInput.fill('1000');
    await durationInput.fill('65');
    await pollUsdCloseTo(monthlyCost, 12.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 5.5, 0.02);

    await runsInput.fill('-50');
    await durationInput.fill('-10');

    // Poll until negative inputs settle off $12.00 OR show a validation alert, never displaying negative USD or NaN
    await expect
      .poll(
        async () => {
          const costText = await monthlyCost.innerText();
          const wasteText = await roundingWaste.innerText();
          const alertText = (
            await page.locator('[role="alert"], [aria-live]').allInnerTexts()
          ).join(' ');
          const parsedCost = tryParseUsd(costText);
          const leftBaseline = parsedCost === null || Math.abs(parsedCost - 12.0) > 0.02;
          const hasValidationAlert = /invalid|negative|error|must be|>=?\s*0|positive/i.test(
            alertText,
          );
          return (
            (leftBaseline || hasValidationAlert) &&
            isCleanNonNegativeOrRejectedDisplay(costText) &&
            isCleanNonNegativeOrRejectedDisplay(wasteText)
          );
        },
        {
          timeout: 10_000,
          message:
            'Expected negative inputs to settle to clamped >= $0.00 or clean rejection without NaN/negative USD',
        },
      )
      .toBe(true);

    expect(pageErrors).toEqual([]);
    const settledCostText = await monthlyCost.innerText();
    const settledWasteText = await roundingWaste.innerText();
    expect(settledCostText).not.toMatch(/\b(?:NaN|Infinity)\b/i);
    expect(settledWasteText).not.toMatch(/\b(?:NaN|Infinity)\b/i);
    expect(isCleanNonNegativeOrRejectedDisplay(settledCostText)).toBe(true);
    expect(isCleanNonNegativeOrRejectedDisplay(settledWasteText)).toBe(true);

    // Recover cleanly back to valid 1000 x 65s => $12.00 / $5.50
    await runsInput.fill('1000');
    await durationInput.fill('65');
    await pollUsdCloseTo(monthlyCost, 12.0, 0.02);
    await pollUsdCloseTo(roundingWaste, 5.5, 0.02);
  });

  test('[PG-03] T2-4 Self-hosted runners (runs-on: self-hosted) are billed $0.00 GitHub-hosted cloud spend', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const monthlyCost = page.getByTestId(TEST_IDS.pgMonthlyCost);
    const roundingWaste = page.getByTestId(TEST_IDS.pgRoundingWaste);

    await expect(pgInput).toBeVisible();
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    // First verify live non-zero hosted baseline ($12.00) so $0.00 transition is genuinely falsifiable
    await pgInput.fill(PG_GHA_SINGLE_LINUX);
    await pollUsdCloseTo(monthlyCost, 12.0, 0.02);

    // Both scalar "self-hosted" and array "[self-hosted, linux, x64]" MUST bill $0.00 cloud spend
    await pgInput.fill(GHA_SELF_HOSTED);
    await pollUsdCloseTo(monthlyCost, 0.0, 0.01);
    await pollUsdCloseTo(roundingWaste, 0.0, 0.01);
  });

  test('[PG-03] T2-5 Matrix with exclude/include and dynamic runs-on: ${{ matrix.os }} resolves per-OS rates accurately', async ({
    page,
  }) => {
    // Active cells: 2x linux-x64 + 1x macos + 1x windows ($0.084/min -> $168.00 billed, $77.00 waste)
    const expected = computeGha2026MonthlyCost(
      ['linux-x64', 'linux-x64', 'macos', 'windows'],
      1000,
      65,
    );
    expect(expected.billedMonthlyUsd).toBeCloseTo(168.0, 2);
    expect(expected.roundingWasteUsd).toBeCloseTo(77.0, 2);

    await gotoRoute(page, '/pipeguard/github-actions-audit/');
    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    await expect(pgInput).toBeVisible();

    await pgInput.fill(GHA_MATRIX_EXCLUDE_INCLUDE);
    await page.getByTestId(TEST_IDS.pgRunsInput).fill('1000');
    await page.getByTestId(TEST_IDS.pgDurationInput).fill('65');

    await pollUsdCloseTo(page.getByTestId(TEST_IDS.pgMonthlyCost), expected.billedMonthlyUsd, 0.02);
    await pollUsdCloseTo(
      page.getByTestId(TEST_IDS.pgRoundingWaste),
      expected.roundingWasteUsd,
      0.02,
    );
  });
});
