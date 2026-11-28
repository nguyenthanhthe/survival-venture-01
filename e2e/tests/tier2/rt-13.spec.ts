import type { Page } from '@playwright/test';
import {
  TEST_IDS,
  activateDemoLicense,
  assertProActionGated,
  createZeroEgressGuard,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  assertValidJunitXml,
  assertValidSarif,
  parseCliFindingsJson,
  resolveDemoLicenseKey,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { sha256Hex } from '../../helpers/crypto-fixtures';
import {
  PII_FIXTURES,
  RT_MULTI_FORMAT,
  RT_XSS_MIXED_INPUT,
  SYNTHETIC_SECRETS,
  XSS_PAYLOADS,
} from '../../helpers/data-fixtures';

async function closeLicenseModalIfVisible(page: Page): Promise<void> {
  const modal = page.getByTestId(TEST_IDS.licenseModal);
  if (!(await modal.isVisible().catch(() => false))) {
    return;
  }
  await page.keyboard.press('Escape');
  if (await modal.isVisible().catch(() => false)) {
    const closeBtn = modal
      .locator(
        'button[aria-label*="close" i], button:has-text("Close"), button:has-text("×"), button:has-text("Done")',
      )
      .first();
    if (await closeBtn.isVisible().catch(() => false)) {
      await closeBtn.click();
    } else {
      await page.getByTestId(TEST_IDS.licenseStatusBtn).click();
    }
  }
  await expect(modal).toBeHidden({ timeout: 5_000 });
}

const PRO_LOCK_ALERT_REGEX =
  /\b(?:pro|license|upgrade|locked|unlock|activate|commercial)\b/i;

async function hasVisibleProLockAlert(page: Page): Promise<boolean> {
  const texts = await page
    .locator('[role="alert"], [aria-live]')
    .allInnerTexts();
  return texts.some((t) => PRO_LOCK_ALERT_REGEX.test(t));
}

async function seedEnvAndWaitRedacted(page: Page): Promise<void> {
  await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
  await expect
    .poll(async () => {
      const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
      const findings = (
        await page.getByTestId(TEST_IDS.rtFindingsList).innerText()
      ).trim();
      return (
        out.includes('LOG_LEVEL=info') &&
        !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
        findings.length > 0
      );
    })
    .toBe(true);
}

test.describe('RT-13 Tier 2 — Compliance Exports Pro Gate, XSS/XML Escaping, Zero-Leak & Clean Runs', () => {
  test('[RT-13] T2-1 Pro Gate: Compliance receipt, SARIF, and JUnit Web exports are blocked without Pro license', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await seedEnvAndWaitRedacted(page);

    const licenseModal = page.getByTestId(TEST_IDS.licenseModal);
    const gatedButtons = [
      TEST_IDS.rtExportReceiptBtn,
      TEST_IDS.rtExportSarifBtn,
      TEST_IDS.rtExportJunitBtn,
    ] as const;

    for (const [i, btnId] of gatedButtons.entries()) {
      if (i > 0) {
        if (await licenseModal.isVisible().catch(() => false)) {
          await closeLicenseModalIfVisible(page);
        } else if (await hasVisibleProLockAlert(page)) {
          await gotoRoute(page, '/redactrail/', { waitUntil: 'load' });
          await seedEnvAndWaitRedacted(page);
        }
      }
      await assertProActionGated(page, page.getByTestId(btnId));
    }

    await closeLicenseModalIfVisible(page);
    await activateDemoLicense(page);

    const unlockedDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );
    expect(unlockedDl.filename).toMatch(/\.html?$/i);
    expect(unlockedDl.text).toMatch(/<html/i);
  });

  test('[RT-13] T2-2 XSS Escaping: Hostile <script>/<img onerror> payloads in input are strictly escaped in exported Compliance HTML', async ({
    page,
    browser,
  }) => {
    const xssRuleYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: xss_receipt_rule',
      `    name: ${JSON.stringify(XSS_PAYLOADS.scriptTag)}`,
      '    pattern: "CORP-[0-9]{8}"',
      '    severity: high',
      '    category: pii',
    ].join('\n');

    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(xssRuleYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await page
      .getByTestId(TEST_IDS.rtInput)
      .fill(`${RT_XSS_MIXED_INPUT}\nticket=CORP-84729103`);

    await expect
      .poll(async () => {
        const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
        return (
          !out.includes('CORP-84729103') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const dl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );

    // Static escaping assertions
    expect(dl.text).not.toContain(XSS_PAYLOADS.scriptTag);
    expect(dl.text).not.toContain(XSS_PAYLOADS.imgOnerror);
    expect(dl.text).not.toContain(XSS_PAYLOADS.svgOnload);
    expect(dl.text).toMatch(/&lt;script&gt;|&#(?:60|x3c);script/i);

    // Live Playwright DOM execution check in fresh isolated context
    const isolatedContext = await browser.newContext();
    const isolatedGuard = await createZeroEgressGuard(isolatedContext);
    const isolatedPageErrors: Error[] = [];

    try {
      const isolatedPage = await isolatedContext.newPage();
      isolatedPage.on('pageerror', (err) => isolatedPageErrors.push(err));
      await isolatedPage.setContent(dl.text, { waitUntil: 'load' });

      const xssVal = await isolatedPage.evaluate(
        () => (window as unknown as { __xss?: unknown }).__xss,
      );
      expect(xssVal).toBeUndefined();
      expect(
        await isolatedPage.locator('img[onerror], svg[onload]').count(),
      ).toBe(0);
      expect(isolatedPageErrors).toHaveLength(0);
      isolatedGuard.assertNoViolations('RT-13 T2-2 HTML receipt DOM');
    } finally {
      await isolatedGuard.dispose();
      await isolatedContext.close();
    }
  });

  test('[RT-13] T2-3 XML Escaping: Input containing &, <, >, ", \' produces well-formed JUnit XML without unescaped markup', async ({
    page,
  }) => {
    const xmlSpecialPolicyYaml = [
      'version: 1',
      'failClosed: true',
      'customRules:',
      '  - id: xml_special_chars',
      `    name: ${JSON.stringify('XML & <Special> "Double" \'Single\' Rule')}`,
      '    pattern: "CORP-[0-9]{8}"',
      '    severity: high',
      '    category: pii',
    ].join('\n');

    const inputDoc = [
      'ticket=CORP-84729103 & <tag> "quote" \'apos\'',
      `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
    ].join('\n');

    // Web Studio export
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtPolicyInput).fill(xmlSpecialPolicyYaml);
    await page.getByTestId(TEST_IDS.rtPolicyApplyBtn).click();
    await page.getByTestId(TEST_IDS.rtInput).fill(inputDoc);

    await expect
      .poll(async () => {
        const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
        return (
          !out.includes('CORP-84729103') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const webJunit = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
    );
    assertValidJunitXml(webJunit.text, {
      expectedTool: 'redactrail',
      minFailures: 2,
      forbiddenSecrets: [SYNTHETIC_SECRETS.awsAccessKeyId],
    });
    expect(webJunit.text).toContain('&amp;');
    expect(webJunit.text).toContain('&lt;');

    // CLI export
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('xml-special.txt', inputDoc);
      const policyPath = await ws.writeFile(
        'xml-policy.yml',
        xmlSpecialPolicyYaml,
      );
      const xmlPath = ws.resolve('junit.xml');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--policy',
        policyPath,
        '--format',
        'junit',
        '--report-out',
        xmlPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const cliXml = await ws.readFile('junit.xml');
      assertValidJunitXml(cliXml, {
        expectedTool: 'redactrail',
        minFailures: 2,
        forbiddenSecrets: [SYNTHETIC_SECRETS.awsAccessKeyId],
      });
      expect(cliXml).toContain('&amp;');
      expect(cliXml).toContain('&lt;');
    }, 'rt13-t2-3-');
  });

  test('[RT-13] T2-4 Zero-Secret Leakage Invariant across ALL 4 formats (SARIF, JUnit, HTML, JSON)', async ({
    page,
  }) => {
    const pemLine1 =
      'MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9kM4vQ7wR2nX8';
    const allForbidden = [
      SYNTHETIC_SECRETS.awsAccessKeyId,
      SYNTHETIC_SECRETS.awsSecretKey,
      SYNTHETIC_SECRETS.stripeLive,
      SYNTHETIC_SECRETS.pemPrivateKey,
      pemLine1,
      PII_FIXTURES.creditCards.valid.visa16,
      PII_FIXTURES.ssns.valid[0],
    ] as const;

    const multiSecretDoc = [
      `AWS_ACCESS_KEY_ID=${SYNTHETIC_SECRETS.awsAccessKeyId}`,
      `AWS_SECRET_ACCESS_KEY=${SYNTHETIC_SECRETS.awsSecretKey}`,
      `STRIPE_SECRET_KEY=${SYNTHETIC_SECRETS.stripeLive}`,
      SYNTHETIC_SECRETS.pemPrivateKey,
      `CARD_PAN=${PII_FIXTURES.creditCards.valid.visa16}`,
      `SSN_ID=${PII_FIXTURES.ssns.valid[0]}`,
    ].join('\n');

    // CLI all 4 formats
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('secrets.env', multiSecretDoc);
      const sarifPath = ws.resolve('out.sarif');
      const junitPath = ws.resolve('out.xml');
      const htmlPath = ws.resolve('out.html');
      const jsonPath = ws.resolve('out.json');

      for (const [format, reportPath] of [
        ['sarif', sarifPath],
        ['junit', junitPath],
        ['html', htmlPath],
        ['json', jsonPath],
      ] as const) {
        const res = await runRedactrail([
          'scan',
          inPath,
          '--format',
          format,
          '--report-out',
          reportPath,
          '--fail-on',
          'none',
          '--license-key',
          demoKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(0);
      }

      const sarifText = await ws.readFile('out.sarif');
      const junitText = await ws.readFile('out.xml');
      const htmlText = await ws.readFile('out.html');
      const jsonText = await ws.readFile('out.json');

      assertValidSarif(sarifText, {
        expectedTool: 'redactrail',
        minResults: 4,
        forbiddenSecrets: allForbidden,
      });
      assertValidJunitXml(junitText, {
        expectedTool: 'redactrail',
        minFailures: 4,
        forbiddenSecrets: allForbidden,
      });

      const parsedFindings = parseCliFindingsJson(jsonText);
      expect(parsedFindings.length).toBeGreaterThanOrEqual(4);
      expect(htmlText).toMatch(/<html/i);

      for (const secret of allForbidden) {
        expect(jsonText).not.toContain(secret);
        expect(htmlText).not.toContain(secret);
      }
    }, 'rt13-t2-4-');

    // Web all 3 downloads
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(multiSecretDoc);
    await expect
      .poll(async () => {
        const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
        return (
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !out.includes(SYNTHETIC_SECRETS.stripeLive) &&
          !out.includes(PII_FIXTURES.ssns.valid[0])
        );
      })
      .toBe(true);

    const webReceipt = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );
    const webSarif = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    const webJunit = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
    );

    expect(webReceipt.text).toMatch(/<html/i);
    expect(webReceipt.text.length).toBeGreaterThan(100);
    assertValidSarif(webSarif.text, {
      expectedTool: 'redactrail',
      minResults: 4,
      forbiddenSecrets: allForbidden,
    });
    assertValidJunitXml(webJunit.text, {
      expectedTool: 'redactrail',
      minFailures: 4,
      forbiddenSecrets: allForbidden,
    });

    for (const artifactText of [webReceipt.text, webSarif.text, webJunit.text]) {
      for (const secret of allForbidden) {
        expect(artifactText).not.toContain(secret);
      }
    }
  });

  test('[RT-13] T2-5 Clean 0-finding input exports valid SARIF (results: []), passing JUnit (0 failures), and clean HTML receipt (CLI exit 0)', async ({
    page,
  }) => {
    const cleanText = RT_MULTI_FORMAT.cleanBenign;
    const expectedHash = sha256Hex(cleanText);

    // Web Studio clean exports
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(cleanText);
    await expect
      .poll(async () => await readFieldText(page.getByTestId(TEST_IDS.rtOutput)))
      .toBe(cleanText);

    const webSarifDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    const webSarif = assertValidSarif(webSarifDl.text, {
      expectedTool: 'redactrail',
    });
    expect(webSarif.runs[0]?.results).toHaveLength(0);

    const webJunitDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
    );
    const webJunit = assertValidJunitXml(webJunitDl.text, {
      expectedTool: 'redactrail',
    });
    expect(webJunit.failureCount).toBe(0);

    const webReceiptDl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );
    expect(webReceiptDl.text).toMatch(/<html/i);
    expect(webReceiptDl.text.toLowerCase()).toContain(expectedHash);

    // CLI clean exports (with --fail-on low -> exit 0 for all 3)
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const cleanPath = await ws.writeFile('clean.txt', cleanText);
      const sarifPath = ws.resolve('clean.sarif');
      const junitPath = ws.resolve('clean.xml');
      const htmlPath = ws.resolve('clean.html');

      for (const [format, reportPath] of [
        ['sarif', sarifPath],
        ['junit', junitPath],
        ['html', htmlPath],
      ] as const) {
        const res = await runRedactrail([
          'scan',
          cleanPath,
          '--format',
          format,
          '--report-out',
          reportPath,
          '--fail-on',
          'low',
          '--license-key',
          demoKey,
        ]);
        expect(res.timedOut).toBe(false);
        expect(res.exitCode).toBe(0);
      }

      const cliSarif = assertValidSarif(await ws.readFile('clean.sarif'), {
        expectedTool: 'redactrail',
      });
      expect(cliSarif.runs[0]?.results).toHaveLength(0);

      const cliJunit = assertValidJunitXml(await ws.readFile('clean.xml'), {
        expectedTool: 'redactrail',
      });
      expect(cliJunit.failureCount).toBe(0);

      const cliHtml = await ws.readFile('clean.html');
      expect(cliHtml).toMatch(/<html/i);
      expect(cliHtml.toLowerCase()).toContain(expectedHash);
    }, 'rt13-t2-5-');
  });
});
