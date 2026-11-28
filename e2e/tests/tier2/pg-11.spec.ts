import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  withTempDir,
} from '../../helpers/cli';
import {
  PG_GHA_SINGLE_LINUX,
  PG_GHA_VULNERABLE_RCE_COST,
  PG_POLICIES,
  XSS_PAYLOADS,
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

async function setCostParams(
  page: Page,
  runsPerMonth: number,
  avgSeconds: number,
): Promise<void> {
  await page.getByTestId(TEST_IDS.pgRunsInput).fill(String(runsPerMonth));
  await page.getByTestId(TEST_IDS.pgDurationInput).fill(String(avgSeconds));
}

async function getVisibleAlertOrFeedbackText(page: Page): Promise<string> {
  return page.evaluate(() => {
    const chunks: string[] = [];
    for (const el of document.querySelectorAll(
      '[role="alert"], [aria-live], [data-testid="license-feedback"]',
    )) {
      const style = window.getComputedStyle(el);
      if (style.display === 'none' || style.visibility === 'hidden') continue;
      const text = (el.textContent ?? '').replace(/\s+/g, ' ').trim();
      if (text.length > 0) chunks.push(text);
    }
    return chunks.join(' | ');
  });
}

async function readWindowXss(page: Page): Promise<unknown> {
  return page.evaluate(() => (window as unknown as Record<string, unknown>).__xss);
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

test.describe('PG-11 Tier 2 — Policy Pro Gate, Expired Suppression, Malformed Policy, Exact Budget Boundary & XSS', () => {
  test('[PG-11] T2-1 Pro Gate (Web & CLI): Policy pack & --max-monthly-cost blocked without Pro license (CLI exits code 2)', async ({
    page,
  }) => {
    // Web: cold-load without license
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_VULNERABLE_RCE_COST);
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(PG_POLICIES.budgetFailYaml);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgPolicyApplyBtn));

    // CLI: default stripLicenseEnv: true, zero --license-key => MUST exit 2
    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('ci.yml', PG_GHA_VULNERABLE_RCE_COST);
      const policyPath = await ws.writeFile('.pipeguard.yml', PG_POLICIES.budgetFailYaml);

      const policyRes = await runPipeguard([
        'audit',
        wfPath,
        '--policy',
        policyPath,
        '--format',
        'json',
      ]);
      expect(policyRes.exitCode).toBe(2);
      expect(policyRes.stderr).toMatch(/license|pro/i);

      const budgetRes = await runPipeguard([
        'audit',
        wfPath,
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '50',
        '--fail-on',
        'none',
      ]);
      expect(budgetRes.exitCode).toBe(2);
      expect(budgetRes.stderr).toMatch(/license|pro/i);
    });
  });

  test('[PG-11] T2-2 Expired suppression (expires: "2020-01-01") in .pipeguard.yml is NOT honored (finding remains active)', async ({
    page,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    let targetRuleId = '';
    let expiredPolicy = '';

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
      expect(baseRes.exitCode).toBe(0);
      const initialFindings = parseCliFindingsJson(baseRes.stdout);
      const first = initialFindings[0];
      expect(first).toBeDefined();
      if (!first) {
        throw new Error('Expected at least 1 finding on PG_GHA_FOCUSED_POLICY');
      }
      targetRuleId = first.id;

      expiredPolicy = [
        'version: 1',
        'suppressions:',
        `  - ruleId: "${targetRuleId}"`,
        '    reason: "Expired temporary waiver"',
        '    expires: "2020-01-01"',
      ].join('\n');
      const policyPath = await ws.writeFile('expired.yml', expiredPolicy);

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
      expect(afterRes.exitCode, `Expired suppression stderr: ${afterRes.stderr}`).toBe(0);
      const afterFindings = parseCliFindingsJson(afterRes.stdout);
      expect(afterFindings.some((f) => f.id === targetRuleId)).toBe(true);
      expect(afterFindings.length).toBe(initialFindings.length);
    });

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_FOCUSED_POLICY);
    const list = page.getByTestId(TEST_IDS.pgFindingsList);
    await expect(list).toContainText(targetRuleId);

    // First apply a valid future suppression (2099-12-31) to prove live Web Worker policy suppression removes targetRuleId
    const validFuturePolicy = [
      'version: 1',
      'suppressions:',
      `  - ruleId: "${targetRuleId}"`,
      '    reason: "Active temporary waiver"',
      '    expires: "2099-12-31"',
    ].join('\n');
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(validFuturePolicy);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect(list).not.toContainText(targetRuleId);

    // Then replace with expired waiver (2020-01-01) -> expired suppression MUST restore targetRuleId
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(expiredPolicy);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect(list).toContainText(targetRuleId);
  });

  test('[PG-11] T2-3 Malformed YAML or negative maxMonthlyCiCostUsd rejected cleanly (Web error UI; CLI exit 2)', async ({
    page,
    pageErrors,
  }) => {
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('focused.yml', PG_GHA_FOCUSED_POLICY);
      const malformedPath = await ws.writeFile('malformed.yml', PG_POLICIES.invalidYaml);
      const negativePath = await ws.writeFile(
        'negative.yml',
        'version: 1\nmaxMonthlyCiCostUsd: -10\n',
      );

      const resMalformed = await runPipeguard([
        'audit',
        wfPath,
        '--policy',
        malformedPath,
        '--license-key',
        licenseKey,
      ]);
      expect(resMalformed.exitCode).toBe(2);
      expect(resMalformed.stderr.trim().length).toBeGreaterThan(0);

      const resNegPolicy = await runPipeguard([
        'audit',
        wfPath,
        '--policy',
        negativePath,
        '--license-key',
        licenseKey,
      ]);
      expect(resNegPolicy.exitCode).toBe(2);
      expect(resNegPolicy.stderr.trim().length).toBeGreaterThan(0);

      const resNegFlag = await runPipeguard([
        'audit',
        wfPath,
        '--max-monthly-cost',
        '-10',
        '--license-key',
        licenseKey,
      ]);
      expect(resNegFlag.exitCode).toBe(2);
      expect(resNegFlag.stderr.trim().length).toBeGreaterThan(0);
    });

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_FOCUSED_POLICY);
    const policyInput = page.getByTestId(TEST_IDS.pgPolicyInput);
    const applyBtn = page.getByTestId(TEST_IDS.pgPolicyApplyBtn);

    await policyInput.fill(PG_POLICIES.invalidYaml);
    await applyBtn.click();
    await expect
      .poll(
        async () => /invalid|error|parse|yaml|negative/i.test(await getVisibleAlertOrFeedbackText(page)),
        { timeout: 10_000, message: 'Expected validation error for malformed policy YAML' },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);

    // Reload cleanly (Pro license persists in localStorage) so negative-budget alert is guaranteed fresh
    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_FOCUSED_POLICY);
    await page.getByTestId(TEST_IDS.pgPolicyInput).fill('version: 1\nmaxMonthlyCiCostUsd: -10\n');
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();
    await expect
      .poll(
        async () => /invalid|error|negative|budget|cost|>=?\s*0/i.test(await getVisibleAlertOrFeedbackText(page)),
        { timeout: 10_000, message: 'Expected validation error for negative maxMonthlyCiCostUsd' },
      )
      .toBe(true);
    expect(pageErrors).toEqual([]);
  });

  test('[PG-11] T2-4 Budget boundary: cost === maxMonthlyCiCostUsd passes (exit 0); $0.01 over fails (exit 1)', async ({
    page,
  }) => {
    const exactCost = computeGha2026MonthlyCost(['linux-x64'], 1000, 65);
    expect(exactCost.billedMonthlyUsd).toBe(12.0);

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    const demo = await activateDemoLicense(page);
    const licenseKey = demo.key ?? (await resolveDemoLicenseKey({ page }));

    await withTempDir(async (ws) => {
      const wfPath = await ws.writeFile('single-linux.yml', `${PG_GHA_SINGLE_LINUX}\n`);

      const passRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '12.00',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(passRes.exitCode, `Exact $12.00 === $12.00 budget must pass (stderr: ${passRes.stderr})`).toBe(0);

      const failRes = await runPipeguard([
        'audit',
        wfPath,
        '--type',
        'github-actions',
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '11.99',
        '--fail-on',
        'none',
        '--license-key',
        licenseKey,
      ]);
      expect(failRes.exitCode, '$12.00 vs $11.99 budget ($0.01 over) must fail exit 1').toBe(1);
    });

    await page.getByTestId(TEST_IDS.pgInput).fill(`${PG_GHA_SINGLE_LINUX}\n`);
    await setCostParams(page, 1000, 65);
    await expect
      .poll(
        async () => {
          try {
            return Math.abs(parseUsd(await readFieldText(page.getByTestId(TEST_IDS.pgMonthlyCost))) - 12.0) <= 0.01;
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

    await policyInput.fill('version: 1\nmaxMonthlyCiCostUsd: 12.00\n');
    await applyBtn.click();
    await expect(budgetStatus).toContainText(/pass|within|ok|under/i);
    await expect(budgetStatus).not.toContainText(/fail|exceed/i);

    await policyInput.fill('version: 1\nmaxMonthlyCiCostUsd: 11.99\n');
    await applyBtn.click();
    await expect(budgetStatus).toContainText(/fail|exceed|over|breach/i);
  });

  test('[PG-11] T2-5 XSS payload inside suppression reason is safely escaped in UI and reports', async ({
    page,
    context,
    pageErrors,
  }) => {
    let targetRuleId = '';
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
      expect(baseRes.exitCode).toBe(0);
      const findings = parseCliFindingsJson(baseRes.stdout);
      const first = findings[0];
      expect(first).toBeDefined();
      if (!first) {
        throw new Error('Expected at least 1 finding on PG_GHA_FOCUSED_POLICY');
      }
      targetRuleId = first.id;
    });

    const xssReason = `${XSS_PAYLOADS.scriptTag}${XSS_PAYLOADS.imgOnerror}`;
    const xssPolicy = [
      'version: 1',
      'suppressions:',
      `  - ruleId: "${targetRuleId}"`,
      `    reason: '${xssReason}'`,
      '    expires: "2099-12-31"',
    ].join('\n');

    await gotoRoute(page, '/pipeguard/');
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible();
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.pgInput).fill(PG_GHA_FOCUSED_POLICY);
    await expect(page.getByTestId(TEST_IDS.pgFindingsList)).toContainText(targetRuleId);

    await page.getByTestId(TEST_IDS.pgPolicyInput).fill(xssPolicy);
    await page.getByTestId(TEST_IDS.pgPolicyApplyBtn).click();

    await expect
      .poll(async () => !(await readFieldText(page.getByTestId(TEST_IDS.pgFindingsList))).includes(targetRuleId), {
        timeout: 10_000,
      })
      .toBe(true);
    expect(await readWindowXss(page)).toBeUndefined();
    expect(pageErrors).toEqual([]);

    const downloaded = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportReportBtn).click(),
    );
    expect(downloaded.text).not.toContain(XSS_PAYLOADS.scriptTag);
    expect(downloaded.text).not.toContain(XSS_PAYLOADS.imgOnerror);

    const reportPage = await context.newPage();
    try {
      await reportPage.setContent(downloaded.text, { waitUntil: 'load' });
      expect(await readWindowXss(reportPage)).toBeUndefined();
      expect(await reportPage.locator('img[onerror]').count()).toBe(0);
    } finally {
      await reportPage.close();
    }
  });
});
