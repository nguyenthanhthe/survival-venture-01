import type { Locator, Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_GHA_HARDENED,
  computeGha2026MonthlyCost,
} from '../../helpers/data-fixtures';

function parseUsd(rawText: string): number {
  const normalized = rawText.replace(/,/g, '');
  const match =
    /\$\s*(-?\d+(?:\.\d+)?)/.exec(normalized) ??
    /(-?\d+(?:\.\d+)?)\s*(?:USD|\/mo)/i.exec(normalized);
  const numStr = match?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse USD dollar amount from "${rawText}"`);
  }
  const value = Number.parseFloat(numStr);
  if (!Number.isFinite(value)) {
    throw new Error(`Non-finite USD value parsed from "${rawText}"`);
  }
  return value;
}

function parseScore(rawText: string): number {
  const trimmed = rawText.trim();
  if (/NaN|Infinity/i.test(trimmed)) {
    throw new Error(`Posture score contains NaN/Infinity: "${trimmed}"`);
  }
  const match = /(\d+(?:\.\d+)?)/.exec(trimmed);
  const numStr = match?.[1];
  if (!numStr) {
    throw new Error(`Unable to parse numeric posture score from "${trimmed}"`);
  }
  return Number.parseFloat(numStr);
}

async function setCostParams(
  page: Page,
  runsPerMonth: number,
  avgSeconds: number,
): Promise<void> {
  await page.getByTestId(TEST_IDS.pgRunsInput).fill(String(runsPerMonth));
  await page.getByTestId(TEST_IDS.pgDurationInput).fill(String(avgSeconds));
}

async function selectFilterOption(control: Locator, pattern: RegExp): Promise<void> {
  const tagName = await control.evaluate((el) => el.tagName.toUpperCase());
  if (tagName === 'SELECT') {
    const options = await control.locator('option').evaluateAll((els) =>
      els.map((el) => ({
        value: (el as HTMLOptionElement).value,
        label: (el.textContent ?? '').trim(),
      })),
    );
    const matched = options.find((opt) => pattern.test(opt.value) || pattern.test(opt.label));
    if (!matched) {
      throw new Error(`No <option> matching ${pattern} found in ${JSON.stringify(options)}`);
    }
    await control.selectOption(matched.value);
    return;
  }
  const btn = control
    .locator('button, [role="radio"], [role="tab"]')
    .filter({ hasText: pattern })
    .first();
  await expect(btn).toBeVisible();
  await btn.click();
}

const PG_GHA_FOCUSED_POLICY =
  [
    'name: Focused Policy Workflow',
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
    '    runs-on: ubuntu-latest',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "focused build"',
  ].join('\n') + '\n';

const PG_GHA_MACOS_BATCH_WF =
  [
    'name: macOS Release CI',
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
    '    timeout-minutes: 10',
    '    steps:',
    '      - uses: actions/checkout@v4',
    '      - run: echo "macos"',
  ].join('\n') + '\n';

const PG_GHA_UNPINNED_ONLY =
  [
    'name: Unpinned SHA Policy Check',                      // L1
    'on:',                                                  // L2
    '  push:',                                              // L3
    '    branches: [main]',                                 // L4
    'permissions:',                                         // L5
    '  contents: read',                                     // L6
    'concurrency:',                                         // L7
    '  group: ${{ github.workflow }}-${{ github.ref }}',    // L8
    '  cancel-in-progress: true',                           // L9
    'jobs:',                                                // L10
    '  linux-test:',                                        // L11
    '    runs-on: ubuntu-latest',                           // L12
    '    timeout-minutes: 10',                              // L13
    '    steps:',                                           // L14
    '      - uses: actions/checkout@v4',                    // L15
    '        with:',                                        // L16
    '          persist-credentials: false',                 // L17
    '      - run: echo "linux"',                            // L18
  ].join('\n') + '\n';

const PG_GHA_SINGLE_MACOS_HARDENED =
  [
    'name: Hardened macOS CI',
    'on:',
    '  push:',
    '    branches: [main]',
    'permissions:',
    '  contents: read',
    'concurrency:',
    '  group: ${{ github.workflow }}-${{ github.ref }}',
    '  cancel-in-progress: true',
    'jobs:',
    '  macos-check:',
    '    runs-on: macos-latest',
    '    timeout-minutes: 15',
    '    steps:',
    '      - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11',
    '        with:',
    '          persist-credentials: false',
    '      - run: echo "clean macos"',
  ].join('\n') + '\n';

test.describe('PG-11 Tier 1 — Custom Org Policy Pack (.pipeguard.yml) & CI Monthly Spend Budget Gate (Pro)', () => {
  test('[PG-11] T1-1 Applies .pipeguard.yml suppression with future expiry & reason, removing suppressed rule from findings', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    let targetRuleId = '';
    let policyYaml = '';

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('focused.yml', PG_GHA_FOCUSED_POLICY);

      const baseRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'none',
      ]);
      expect(baseRes.exitCode, `Baseline stderr: ${baseRes.stderr}`).toBe(0);
      const initialFindings = parseCliFindingsJson(baseRes.stdout);
      expect(initialFindings.length).toBeGreaterThanOrEqual(1);

      const firstFinding = initialFindings[0];
      expect(firstFinding).toBeDefined();
      if (!firstFinding) {
        throw new Error('Expected at least 1 finding on PG_GHA_FOCUSED_POLICY');
      }
      targetRuleId = firstFinding.id;

      policyYaml = [
        'version: 1',
        'suppressions:',
        `  - ruleId: "${targetRuleId}"`,
        '    reason: "Approved temporary migration waiver"',
        '    expires: "2099-12-31"',
      ].join('\n');
      const policyPath = await ws.writeFile('.pipeguard.yml', policyYaml);

      const afterRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(afterRes.exitCode, `Suppressed stderr: ${afterRes.stderr}`).toBe(0);
      const afterFindings = parseCliFindingsJson(afterRes.stdout);
      expect(afterFindings.length).toBeLessThan(initialFindings.length);
      expect(afterFindings.every((f) => f.id !== targetRuleId)).toBe(true);
    });

    const pgInput = page.getByTestId(TEST_IDS.pgInput);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    const scoreLoc = page.getByTestId(TEST_IDS.pgPostureScore);

    await pgInput.fill(PG_GHA_FOCUSED_POLICY);
    await expect(list).toContainText(targetRuleId);
    const scoreBefore = parseScore(await readFieldText(scoreLoc));

    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(policyYaml);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();

    await expect
      .poll(async () => !(await readFieldText(list)).includes(targetRuleId), {
        timeout: 10_000,
        message: `Expected suppressed rule ${targetRuleId} to be removed from pg-findings-list`,
      })
      .toBe(true);
    await expect
      .poll(async () => parseScore(await readFieldText(scoreLoc)), { timeout: 10_000 })
      .toBeGreaterThan(scoreBefore);
  });

  test('[PG-11] T1-2 Applies .pipeguard.yml severity override reflected in Web findings and CLI --fail-on gate', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    let targetRuleId = '';
    let overrideYaml = '';

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('focused.yml', PG_GHA_FOCUSED_POLICY);

      // Baseline has ZERO critical findings => --fail-on critical exits 0
      const baseRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--format',
        'json',
        '--fail-on',
        'critical',
      ]);
      expect(baseRes.exitCode, `Baseline should have 0 critical findings: ${baseRes.stderr}`).toBe(
        0,
      );
      const initialFindings = parseCliFindingsJson(baseRes.stdout);
      const target = initialFindings.find((f) => f.severity !== 'critical');
      expect(target, 'Expected at least 1 non-critical finding to override').toBeDefined();
      if (!target) {
        throw new Error('Expected non-critical finding');
      }
      targetRuleId = target.id;

      overrideYaml = ['version: 1', 'severityOverrides:', `  ${targetRuleId}: critical`].join(
        '\n',
      );
      const policyPath = await ws.writeFile('override.yml', overrideYaml);

      // Post-override MUST flip --fail-on critical from exit 0 -> exit 1
      const afterRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'critical',
        '--license-key',
        licenseKey,
      ]);
      expect(afterRes.exitCode, `Override to critical must trigger exit 1 (stderr: ${afterRes.stderr})`).toBe(1);

      const afterFindings = parseCliFindingsJson(afterRes.stdout);
      const overridden = afterFindings.filter((f) => f.id === targetRuleId);
      expect(overridden.length).toBeGreaterThanOrEqual(1);
      expect(overridden.every((f) => f.severity === 'critical')).toBe(true);
    });

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_FOCUSED_POLICY);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(targetRuleId);

    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(overrideYaml);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();

    await selectFilterOption(page.getByTestId(TEST_IDS.pgFilterSeverity), /^critical$/i);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(targetRuleId);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/critical/i);
  });

  test('[PG-11] T1-3 Enforces maxMonthlyCiCostUsd budget showing FAIL when exceeded and PASS when within budget in pg-budget-status', async ({
    page,
  }) => {
    const expMacos = computeGha2026MonthlyCost(['macos'], 1000, 65);
    expect(expMacos.billedMonthlyUsd).toBeCloseTo(124.0, 2);

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_MACOS_BATCH_WF);
    await setCostParams(page, 1000, 65);

    await expect
      .poll(
        async () => {
          try {
            const usd = parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost)));
            return Math.abs(usd - expMacos.billedMonthlyUsd) <= 0.02;
          } catch {
            return false;
          }
        },
        { timeout: 10_000 },
      )
      .toBe(true);

    const policyInput = page.getByTestId(TEST_IDS.pgPolicyInput);
    const applyBtn = page.getByTestId(TEST_IDS.pgPolicyApplyBtn);
    const budgetStatus = page.getByTestId(TEST_IDS.pgBudgetStatus);

    // $124.00 > $50 => FAIL
    await policyInput.fill('version: 1\nmaxMonthlyCiCostUsd: 50\n');
    await applyBtn.click();
    await expect(budgetStatus).toContainText(/fail|exceed|over|breach/i);

    // $124.00 <= $500 => PASS
    await policyInput.fill('version: 1\nmaxMonthlyCiCostUsd: 500\n');
    await applyBtn.click();
    await expect(budgetStatus).toContainText(/pass|within|ok|under/i);
    await expect(budgetStatus).not.toContainText(/fail|exceed/i);
  });

  test('[PG-11] T1-4 Enforces pinned-SHA policy requirement flagging unpinned actions as policy failure', async ({
    page,
  }) => {
    const pinnedPolicy = 'version: 1\nrequirePinnedSha: true\n';

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await withTempDir(async (ws) => {
      const policyPath = await ws.writeFile('pinned.yml', pinnedPolicy);
      const unpinnedPath = await ws.writeFile('unpinned.yml', PG_GHA_UNPINNED_ONLY);
      const hardenedPath = await ws.writeFile('hardened.yml', `${PG_GHA_HARDENED}\n`);

      const unpinnedRes = await runPipeguard([
        'audit',
        unpinnedPath,
        '--type',
        'github-actions',
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'high',
        '--license-key',
        licenseKey,
      ]);
      expect(unpinnedRes.exitCode, `Unpinned workflow under requirePinnedSha must exit 1`).toBe(1);
      const findings = parseCliFindingsJson(unpinnedRes.stdout);
      expect(
        findings.some(
          (f) =>
            f.line === 15 &&
            ['critical', 'high'].includes(f.severity) &&
            /pin|sha|v4|unpinned/i.test(`${f.id} ${f.title} ${f.message}`),
        ),
        'Expected high/critical unpinned SHA finding on line 15 under requirePinnedSha',
      ).toBe(true);

      const pinnedRes = await runPipeguard([
        'audit',
        hardenedPath,
        '--type',
        'github-actions',
        '--policy',
        policyPath,
        '--format',
        'json',
        '--fail-on',
        'high',
        '--license-key',
        licenseKey,
      ]);
      expect(pinnedRes.exitCode, `40-hex pinned workflow must exit 0 (stderr: ${pinnedRes.stderr})`).toBe(0);
    });

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_UNPINNED_ONLY);
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(pinnedPolicy);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(/pin|sha/i);
  });

  test('[PG-11] T1-5 CLI --max-monthly-cost exits code 1 when exceeded even with --fail-on none', async ({
    page,
  }) => {
    const licenseKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('macos-clean.yml', PG_GHA_SINGLE_MACOS_HARDENED);
      const policyPath = await ws.writeFile(
        'budget-50.yml',
        'version: 1\nmaxMonthlyCiCostUsd: 50\n',
      );

      // $124.00 > $50 => exit 1 even with --fail-on none
      const exceedFlagRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '50',
        '--fail-on',
        'none',
        '--format',
        'json',
        '--license-key',
        licenseKey,
      ]);
      expect(exceedFlagRes.exitCode).toBe(1);

      // $124.00 <= $500 => exit 0
      const withinFlagRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '500',
        '--fail-on',
        'none',
        '--format',
        'json',
        '--license-key',
        licenseKey,
      ]);
      expect(withinFlagRes.exitCode, `Within budget stderr: ${withinFlagRes.stderr}`).toBe(0);

      // Policy file maxMonthlyCiCostUsd: 50 + --fail-on none => exit 1
      const exceedPolicyRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--policy',
        policyPath,
        '--fail-on',
        'none',
        '--format',
        'json',
        '--license-key',
        licenseKey,
      ]);
      expect(exceedPolicyRes.exitCode).toBe(1);
    });
  });
});
