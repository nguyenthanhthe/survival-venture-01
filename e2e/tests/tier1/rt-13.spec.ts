import {
  TEST_IDS,
  activateDemoLicense,
  expect,
  gotoRoute,
  readFieldText,
  test,
  triggerDownload,
} from '../../helpers/zero-egress';
import {
  assertValidJunitXml,
  assertValidSarif,
  resolveDemoLicenseKey,
  runRedactrail,
  withTempDir,
} from '../../helpers/cli';
import { sha256Hex } from '../../helpers/crypto-fixtures';
import {
  RT_MULTI_FORMAT,
  SYNTHETIC_SECRETS,
} from '../../helpers/data-fixtures';

const RECEIPT_FORBIDDEN_SECRETS = [
  SYNTHETIC_SECRETS.awsAccessKeyId,
  SYNTHETIC_SECRETS.awsSecretKey,
  SYNTHETIC_SECRETS.stripeLive,
  SYNTHETIC_SECRETS.postgresUri,
] as const;

test.describe('RT-13 Tier 1 — Compliance Sanitization Certificate + SARIF 2.1.0 + JUnit XML + CLI/Action (Pro)', () => {
  test('[RT-13] T1-1 rt-export-receipt-btn downloads self-contained HTML Compliance Certificate with SHA-256 digests, NIST/SOC2/GDPR/ISO27001 mappings & ZERO raw secrets', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    const findingsList = page.getByTestId(TEST_IDS.rtFindingsList);

    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        const findings = (await findingsList.innerText()).trim();
        return (
          findings.length > 0 &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !out.includes(SYNTHETIC_SECRETS.stripeLive)
        );
      })
      .toBe(true);

    const dl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );

    expect(dl.filename).toMatch(/\.html?$/i);
    expect(dl.text).toMatch(/<!doctype html>|<html[\s>]/i);
    expect(dl.text).not.toMatch(/<script[^>]+src=["']https?:/i);
    expect(dl.text).not.toMatch(/<link[^>]+href=["']https?:/i);

    const shaDigests = dl.text.match(/[0-9a-fA-F]{64}/g) ?? [];
    expect(shaDigests.length).toBeGreaterThanOrEqual(2);

    expect(dl.text).toMatch(/NIST/i);
    expect(dl.text).toMatch(/SOC\s*2/i);
    expect(dl.text).toMatch(/GDPR/i);
    expect(dl.text).toMatch(/ISO\s*27001/i);

    for (const secret of RECEIPT_FORBIDDEN_SECRETS) {
      expect(dl.text).not.toContain(secret);
    }
  });

  test('[RT-13] T1-2 rt-export-sarif-btn downloads schema-valid SARIF 2.1.0 JSON with 1-indexed locations & ZERO raw secrets', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(async () => {
        const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
        return (
          out.includes('LOG_LEVEL=info') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const dl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportSarifBtn).click(),
    );
    expect(dl.filename).toMatch(/\.sarif(\.json)?$|\.json$/i);

    const sarif = assertValidSarif(dl.text, {
      expectedTool: 'redactrail',
      minResults: 3,
      forbiddenSecrets: RECEIPT_FORBIDDEN_SECRETS,
    });

    const results = sarif.runs[0]?.results ?? [];
    expect(results.length).toBeGreaterThanOrEqual(3);
    expect(
      results.every((r) => {
        const region = r.locations?.[0]?.physicalLocation?.region;
        return Boolean(region && (region.startLine ?? 0) >= 1);
      }),
    ).toBe(true);
  });

  test('[RT-13] T1-3 rt-export-junit-btn downloads well-formed JUnit XML with <testsuite>, <testcase>, and <failure> elements', async ({
    page,
  }) => {
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(RT_MULTI_FORMAT.env);
    await expect
      .poll(async () => {
        const out = await readFieldText(page.getByTestId(TEST_IDS.rtOutput));
        return (
          out.includes('LOG_LEVEL=info') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId)
        );
      })
      .toBe(true);

    const dl = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportJunitBtn).click(),
    );
    expect(dl.filename).toMatch(/\.xml$/i);

    const summary = assertValidJunitXml(dl.text, {
      expectedTool: 'redactrail',
      minFailures: 3,
      forbiddenSecrets: RECEIPT_FORBIDDEN_SECRETS,
    });
    expect(summary.testsuiteCount).toBeGreaterThanOrEqual(1);
    expect(summary.testcaseCount).toBeGreaterThanOrEqual(summary.failureCount);
    expect(summary.failureCount).toBeGreaterThanOrEqual(3);
  });

  test('[RT-13] T1-4 CLI redactrail scan emits valid SARIF 2.1.0, JUnit XML, and HTML receipt via --format and --report-out', async ({
    page,
  }) => {
    const demoKey = await resolveDemoLicenseKey({ page });

    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('prod.env', RT_MULTI_FORMAT.env);
      const sarifPath = ws.resolve('report.sarif');
      const junitPath = ws.resolve('report.xml');
      const htmlPath = ws.resolve('receipt.html');

      const sarifRes = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'sarif',
        '--report-out',
        sarifPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(sarifRes.timedOut).toBe(false);
      expect(sarifRes.exitCode).toBe(0);

      const junitRes = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'junit',
        '--report-out',
        junitPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(junitRes.timedOut).toBe(false);
      expect(junitRes.exitCode).toBe(0);

      const htmlRes = await runRedactrail([
        'scan',
        inPath,
        '--format',
        'html',
        '--report-out',
        htmlPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(htmlRes.timedOut).toBe(false);
      expect(htmlRes.exitCode).toBe(0);

      assertValidSarif(await ws.readFile('report.sarif'), {
        expectedTool: 'redactrail',
        minResults: 3,
        forbiddenSecrets: RECEIPT_FORBIDDEN_SECRETS,
      });

      assertValidJunitXml(await ws.readFile('report.xml'), {
        expectedTool: 'redactrail',
        minFailures: 3,
        forbiddenSecrets: RECEIPT_FORBIDDEN_SECRETS,
      });

      const receiptHtml = await ws.readFile('receipt.html');
      expect(receiptHtml).toMatch(/<html/i);
      expect(receiptHtml).toMatch(/NIST/i);
      expect(receiptHtml).toMatch(/SOC\s*2/i);
      expect(receiptHtml).toMatch(/GDPR/i);
      expect(receiptHtml).toMatch(/ISO\s*27001/i);
      for (const secret of RECEIPT_FORBIDDEN_SECRETS) {
        expect(receiptHtml).not.toContain(secret);
      }
    }, 'rt13-t1-4-');
  });

  test('[RT-13] T1-5 Input & output SHA-256 digests in compliance receipt match independent Node crypto SHA-256 hashes', async ({
    page,
  }) => {
    const rawInput = RT_MULTI_FORMAT.env;
    const expectedInputHash = sha256Hex(rawInput);

    // Web Studio parity check
    await gotoRoute(page, '/redactrail/');
    await activateDemoLicense(page);

    await page.getByTestId(TEST_IDS.rtInput).fill(rawInput);
    const rtOutput = page.getByTestId(TEST_IDS.rtOutput);
    await expect
      .poll(async () => {
        const out = await readFieldText(rtOutput);
        return (
          out.includes('LOG_LEVEL=info') &&
          !out.includes(SYNTHETIC_SECRETS.awsAccessKeyId) &&
          !out.includes(SYNTHETIC_SECRETS.stripeLive)
        );
      })
      .toBe(true);

    const webSanitized = await readFieldText(rtOutput);
    const expectedWebOutHash = sha256Hex(webSanitized);
    expect(expectedWebOutHash).not.toBe(expectedInputHash);

    const webReceipt = await triggerDownload(page, () =>
      page.getByTestId(TEST_IDS.rtExportReceiptBtn).click(),
    );
    const webReceiptLower = webReceipt.text.toLowerCase();
    expect(webReceiptLower).toContain(expectedInputHash);
    expect(webReceiptLower).toContain(expectedWebOutHash);

    // CLI parity check
    const demoKey = await resolveDemoLicenseKey({ page });
    await withTempDir(async (ws) => {
      const inPath = await ws.writeFile('prod.env', rawInput);
      const cleanPath = ws.resolve('clean.env');
      const htmlPath = ws.resolve('receipt.html');

      const res = await runRedactrail([
        'scan',
        inPath,
        '--out',
        cleanPath,
        '--format',
        'html',
        '--report-out',
        htmlPath,
        '--fail-on',
        'none',
        '--license-key',
        demoKey,
      ]);
      expect(res.timedOut).toBe(false);
      expect(res.exitCode).toBe(0);

      const cliSanitized = await ws.readFile('clean.env');
      const expectedCliOutHash = sha256Hex(cliSanitized);
      expect(expectedCliOutHash).not.toBe(expectedInputHash);

      const cliReceiptLower = (await ws.readFile('receipt.html')).toLowerCase();
      expect(cliReceiptLower).toContain(expectedInputHash);
      expect(cliReceiptLower).toContain(expectedCliOutHash);
    }, 'rt13-t1-5-');
  });
});
