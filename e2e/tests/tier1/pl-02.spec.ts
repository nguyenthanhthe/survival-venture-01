import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  activateLicenseKey,
  assertProActionGated,
  clearLicense,
  expect,
  gotoRoute,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runPipeguard,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { decodeLicenseKeyUnsafe } from '../../helpers/crypto-fixtures';
import {
  PG_GHA_SINGLE_LINUX,
  PG_GHA_VULNERABLE_RCE_COST,
  RT_MULTI_FORMAT,
  RT_POLICIES,
  RT_POLICY_TEST_INPUT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

const LICENSE_KEY_REGEX =
  /(?<![A-Za-z0-9_-])ZS1E?\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])/;
const ACTIVE_LICENSE_STATUS_REGEX = /pro|team|demo|active|licensed|unlock/i;

async function findStoredLicenseKeys(page: Page): Promise<string[]> {
  const rawValues = await page.evaluate(() => {
    const vals: string[] = [];
    for (let i = 0; i < window.localStorage.length; i += 1) {
      const k = window.localStorage.key(i);
      if (k !== null) {
        const v = window.localStorage.getItem(k);
        if (v !== null) vals.push(v);
      }
    }
    return vals;
  });
  const keys: string[] = [];
  for (const v of rawValues) {
    const m = v.match(LICENSE_KEY_REGEX);
    if (m) keys.push(m[0]);
  }
  return keys;
}

async function dismissLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible())) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible()) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible()) {
      await closeBtn.click();
    }
  }
  if (await modal.isVisible()) {
    await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

test.describe('PL-02 Tier 1 — Dual-Algorithm Offline License Verifier & Activation Flow', () => {
  test('[PL-02] T1-1 Activates dev-test demo license via license-modal -> license-demo-btn with positive offline feedback', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/redactrail/');

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    // Confirm Free tier gates Pro SARIF export before activation
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    const modal = page.getByTestId(TEST_IDS.licenseModal);
    if (!(await modal.isVisible())) {
      await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
      await expect(modal).toBeVisible();
    }

    await expect(page.getByTestId(TEST_IDS.licenseKeyInput)).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.licenseActivateBtn)).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.licenseDemoBtn)).toBeVisible();
    await expect(page.getByTestId(TEST_IDS.licenseClearBtn)).toBeVisible();

    const demo = await activateDemoLicense(page);
    if (demo.feedbackText.length > 0) {
      expect(demo.feedbackText).toMatch(
        /pro|demo|active|valid|unlock|license|suite|team/i,
      );
      expect(demo.feedbackText).not.toMatch(
        /invalid|reject|error|fail|expired|mismatch/i,
      );
    }

    await expect(page.getByTestId(TEST_IDS.licenseStatusBtn)).toContainText(
      ACTIVE_LICENSE_STATUS_REGEX,
      { timeout: 10_000 },
    );

    const sarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    expect(sarif.sizeBytes).toBeGreaterThan(100);
    assertValidSarif(sarif.text, {
      expectedTool: 'redactrail',
      minResults: 1,
      forbiddenSecrets: [SYNTHETIC_SECRETS.awsAccessKeyId],
    });

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T1-1');
  });

  test('[PL-02] T1-2 Activated license persists across page.reload() and cross-route navigation via localStorage', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    const lsLen = await page.evaluate(() => window.localStorage.length);
    expect(lsLen).toBeGreaterThan(0);

    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.getByTestId(TEST_IDS.licenseStatusBtn)).toContainText(
      ACTIVE_LICENSE_STATUS_REGEX,
      { timeout: 10_000 },
    );

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    const rtSarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    assertValidSarif(rtSarif.text, {
      expectedTool: 'redactrail',
      minResults: 1,
    });

    await page.getByTestId(TEST_IDS.navPipeguard).click();
    await expect(page.getByTestId(TEST_IDS.pgInput)).toBeVisible({
      timeout: 10_000,
    });
    await expect(page.getByTestId(TEST_IDS.licenseStatusBtn)).toContainText(
      ACTIVE_LICENSE_STATUS_REGEX,
      { timeout: 10_000 },
    );

    await page
      .getByTestId(TEST_IDS.pgInput)
      .fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.pgFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    const pgSarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.pgExportSarifBtn).click(),
    );
    assertValidSarif(pgSarif.text, {
      expectedTool: 'pipeguard',
      minResults: 1,
    });

    await page.getByTestId(TEST_IDS.navPricing).click();
    await expect(page.getByTestId(TEST_IDS.pricingGrid)).toBeVisible({
      timeout: 10_000,
    });

    const lsLenAfterNav = await page.evaluate(() => window.localStorage.length);
    expect(lsLenAfterNav).toBeGreaterThan(0);
    await expect(page.getByTestId(TEST_IDS.licenseStatusBtn)).toContainText(
      ACTIVE_LICENSE_STATUS_REGEX,
      { timeout: 10_000 },
    );

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T1-2');
  });

  test('[PL-02] T1-3 Clearing license via license-clear-btn immediately revokes Pro access and persists cleared state on reload', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    // Confirm Pro works prior to revocation
    const preClearSarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    assertValidSarif(preClearSarif.text, {
      expectedTool: 'redactrail',
      minResults: 1,
    });

    await clearLicense(page);
    expect(await findStoredLicenseKeys(page)).toEqual([]);

    // Immediately gated pre-reload
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    // Persists cleared state post-reload
    await page.reload({ waitUntil: 'domcontentloaded' });
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    // PipeGuard Pro export is also re-locked
    await gotoRoute(page, '/pipeguard/');
    await page
      .getByTestId(TEST_IDS.pgInput)
      .fill(PG_GHA_VULNERABLE_RCE_COST);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.pgFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);
    await assertProActionGated(page, page.getByTestId(TEST_IDS.pgExportSarifBtn));

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T1-3');
  });

  test('[PL-02] T1-4 Manual entry of valid ECDSA P-256 (ZS1.*) license key via license-key-input + license-activate-btn succeeds offline', async ({
    page,
    pageErrors,
    zeroEgress,
  }) => {
    const validKey = await resolveDemoLicenseKey({ page });
    expect(validKey).toMatch(/^ZS1E?\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

    const decoded = decodeLicenseKeyUnsafe(validKey);
    expect(decoded.payload.v).toBe(1);
    expect(decoded.payload.iss).toBe('survival-venture-01');
    expect(['pro', 'team']).toContain(decoded.payload.tier);
    expect(['redactrail', 'pipeguard', 'suite']).toContain(decoded.payload.prod);
    expect(decoded.signatureBytes.byteLength).toBe(64);

    // Reset any localStorage side-effect from Tier 3 UI key extraction
    await gotoRoute(page, '/redactrail/');
    await page.evaluate(() => window.localStorage.clear());
    await gotoRoute(page, '/redactrail/');

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);

    // Verify locked before manual activation
    await assertProActionGated(page, page.getByTestId(TEST_IDS.rtExportSarifBtn));

    const { feedbackText } = await activateLicenseKey(page, validKey);
    if (feedbackText.length > 0) {
      expect(feedbackText).not.toMatch(
        /invalid|reject|error|fail|expired|mismatch|unknown/i,
      );
    }
    await dismissLicenseModalIfVisible(page);
    await expect(page.getByTestId(TEST_IDS.licenseStatusBtn)).toContainText(
      ACTIVE_LICENSE_STATUS_REGEX,
      { timeout: 10_000 },
    );

    const sarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    assertValidSarif(sarif.text, {
      expectedTool: 'redactrail',
      minResults: 1,
    });

    // Reload and confirm manual activation persisted
    await page.reload({ waitUntil: 'domcontentloaded' });
    await expect(page.getByTestId(TEST_IDS.licenseStatusBtn)).toContainText(
      ACTIVE_LICENSE_STATUS_REGEX,
      { timeout: 10_000 },
    );
    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(
        async () =>
          (await page.getByTestId(TEST_IDS.rtFindingsList).innerText()).trim()
            .length,
        { timeout: 15_000 },
      )
      .toBeGreaterThan(0);
    const sarifAfterReload = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    assertValidSarif(sarifAfterReload.text, {
      expectedTool: 'redactrail',
      minResults: 1,
    });

    expect(pageErrors).toHaveLength(0);
    zeroEgress.assertNoViolations('PL-02 T1-4');
  });

  test('[PL-02] T1-5 CLI accepts valid license via both --license-key flag and ZEROEGRESS_LICENSE_KEY env var', async ({
    page,
  }) => {
    const validKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const rtFile = await ws.writeFile('doc.env', RT_POLICY_TEST_INPUT);
      const rtPolicy = await ws.writeFile('.redactrail.yml', RT_POLICIES.validYaml);
      const pgFile = await ws.writeFile('ci.yml', `${PG_GHA_SINGLE_LINUX}\n`);

      // Negative control: unlicensed Pro feature flags MUST exit 2
      const rtUnlicensed = await runRedactrail([
        'scan',
        rtFile,
        '--policy',
        rtPolicy,
        '--fail-on',
        'none',
      ]);
      expect(rtUnlicensed.timedOut).toBe(false);
      expect(rtUnlicensed.exitCode).toBe(2);

      const pgUnlicensed = await runPipeguard([
        'audit',
        pgFile,
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '50',
        '--fail-on',
        'none',
      ]);
      expect(pgUnlicensed.timedOut).toBe(false);
      expect(pgUnlicensed.exitCode).toBe(2);

      // Accepted via --license-key flag
      const rtFlag = await runRedactrail([
        'scan',
        rtFile,
        '--policy',
        rtPolicy,
        '--format',
        'json',
        '--fail-on',
        'none',
        '--license-key',
        validKey,
      ]);
      expect(rtFlag.timedOut).toBe(false);
      expect(rtFlag.exitCode).toBe(0);
      expect(parseCliFindingsJson(rtFlag.stdout).length).toBeGreaterThanOrEqual(1);

      const pgFlag = await runPipeguard([
        'audit',
        pgFile,
        '--runs-per-month',
        '1000',
        '--avg-seconds',
        '65',
        '--max-monthly-cost',
        '50',
        '--fail-on',
        'none',
        '--license-key',
        validKey,
      ]);
      expect(pgFlag.timedOut).toBe(false);
      expect(pgFlag.exitCode).toBe(0);

      // Accepted via ZEROEGRESS_LICENSE_KEY env var
      const rtEnv = await runRedactrail(
        [
          'scan',
          rtFile,
          '--policy',
          rtPolicy,
          '--format',
          'json',
          '--fail-on',
          'none',
        ],
        { env: { ZEROEGRESS_LICENSE_KEY: validKey } },
      );
      expect(rtEnv.timedOut).toBe(false);
      expect(rtEnv.exitCode).toBe(0);
      expect(parseCliFindingsJson(rtEnv.stdout).length).toBeGreaterThanOrEqual(1);

      const pgEnv = await runPipeguard(
        [
          'audit',
          pgFile,
          '--runs-per-month',
          '1000',
          '--avg-seconds',
          '65',
          '--max-monthly-cost',
          '50',
          '--fail-on',
          'none',
        ],
        { env: { ZEROEGRESS_LICENSE_KEY: validKey } },
      );
      expect(pgEnv.timedOut).toBe(false);
      expect(pgEnv.exitCode).toBe(0);
    }, 'pl02-t1-5-');
  });
});
